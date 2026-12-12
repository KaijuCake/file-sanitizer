"""Local, mask-aware repair of small image defects."""

from __future__ import annotations

from io import BytesIO
from math import atan2, ceil, degrees, hypot
from pathlib import Path

import cv2
import numpy as np
from PIL import Image

MAX_ROTATED_PIXELS = 2_000_000


def read_mask(data: bytes, size: tuple[int, int]) -> Image.Image:
    """Read a grayscale selection in the displayed image's coordinate system."""
    with Image.open(BytesIO(data)) as mask:
        if mask.format != "PNG" or getattr(mask, "n_frames", 1) != 1 or mask.mode not in ("1", "L"):
            raise ValueError("image watermark mask must be a single-frame grayscale PNG")
        if mask.size != size:
            raise ValueError(f"image watermark mask must match the oriented {size[0]}x{size[1]} image")
        return mask.convert("L").point(lambda value: 255 if value >= 128 else 0)


def repair(im: Image.Image, selection: Image.Image, model: Path | None = None) -> Image.Image:
    """Reconstruct selected pixels while keeping the surrounding source pixels."""
    bounds = selection.getbbox()
    if bounds is None:
        raise ValueError("image watermark mask selects no pixels")
    if selection.getextrema() == (255, 255):
        raise ValueError("image watermark selection must leave surrounding pixels for repair")
    if im.mode in ("1", "P", "PA") or "transparency" in im.info:
        im = im.convert("RGBA" if "transparency" in im.info or im.mode == "PA" else "RGB")
    if im.mode not in ("L", "LA", "RGB", "RGBA"):
        raise ValueError(f"watermark repair does not support {im.mode} images")
    if model is not None:
        from . import lama

        return lama.repair(im, selection, model)

    x, y, right, bottom = bounds
    context = 112
    box = max(0, x - context), max(0, y - context), min(im.width, right + context), min(im.height, bottom + context)
    source = np.asarray(im.crop(box))
    mask = np.asarray(selection.crop(box))
    selected = mask != 0
    pixels = source.reshape((*mask.shape, len(im.getbands()))).astype(np.float32)
    has_alpha = im.mode in ("LA", "RGBA")
    if has_alpha:
        # Transparent RGB values should never contribute color to the repair.
        pixels[..., :-1] *= pixels[..., -1:] / 255

    if min(mask.shape) == 1:
        targets = np.flatnonzero(selected)
        known = np.flatnonzero(~selected)
        values = np.column_stack([np.interp(targets, known, channel.ravel()[known])
                                  for channel in np.moveaxis(pixels, 2, 0)])
    else:
        ring_distance = cv2.distanceTransform(255 - mask, cv2.DIST_L2, 5)
        ring_width = max(6, min(24, min(right - x, bottom - y) // 2))
        ring = (ring_distance > 0) & (ring_distance <= ring_width)
        values = _smooth_surface(pixels, selected, ring)
        if values is None:
            values = _donor_fill(pixels, selected, (x - box[0], y - box[1], right - box[0], bottom - box[1]))
        if values is None:
            values = _structure_fill(pixels, selected, ring_distance)

    if has_alpha:
        alpha = np.clip(values[:, -1:], 0, 255)
        values[:, :-1] = np.divide(values[:, :-1] * 255, alpha, out=np.zeros_like(values[:, :-1]),
                                    where=alpha >= 0.5)
    repaired = source.copy()
    values = np.clip(np.rint(values), 0, 255).astype(np.uint8)
    repaired[selected] = values[:, 0] if repaired.ndim == 2 else values
    im.paste(Image.fromarray(repaired), box[:2])
    return im


def _smooth_surface(pixels: np.ndarray, selected: np.ndarray, ring: np.ndarray) -> np.ndarray | None:
    """Fit a low-order color surface only when nearby pixels support it."""
    yy, xx = np.where(ring)
    step = max(1, ceil(len(xx) / 4096))
    yy, xx = yy[::step], xx[::step]
    if len(xx) < 12:
        return None
    height, width = ring.shape

    def basis(x: np.ndarray, y: np.ndarray) -> np.ndarray:
        x, y = 2 * x / width - 1, 2 * y / height - 1
        return np.column_stack((np.ones_like(x), x, y, x * x, x * y, y * y))

    samples = pixels[yy, xx]
    design = basis(xx, yy)
    coefficients, _, rank, _ = np.linalg.lstsq(design, samples, rcond=None)
    if rank < 6:
        return None
    residual = np.abs(design @ coefficients - samples)
    if np.quantile(residual, 0.9) > 2.5 or np.max(residual) > 12:
        return None
    yy, xx = np.where(selected)
    values = np.empty((len(xx), pixels.shape[2]), dtype=np.float32)
    for offset in range(0, len(xx), 65536):
        batch = slice(offset, offset + 65536)
        values[batch] = basis(xx[batch], yy[batch]) @ coefficients
    return values


def _donor_fill(pixels: np.ndarray, selected: np.ndarray,
                bounds: tuple[int, int, int, int]) -> np.ndarray | None:
    """Use a clean nearby patch when its surrounding pixels match the target."""
    x, y, right, bottom = bounds
    height, width = selected.shape
    if max(right - x, bottom - y) > 256:
        return None
    left, top = max(0, x - 8), max(0, y - 8)
    right, bottom = min(width, right + 8), min(height, bottom + 8)
    target = pixels[top:bottom, left:right]
    target_hole = selected[top:bottom, left:right]
    known = ~target_hole
    if np.count_nonzero(known) < 32:
        return None

    # Reject every donor window that contains even one selected pixel.
    th, tw = known.shape
    sums = cv2.integral(selected.astype(np.uint8), sdepth=cv2.CV_32S)
    overlaps = sums[th:, tw:] - sums[th:, :-tw] - sums[:-th, tw:] + sums[:-th, :-tw]
    if np.all(overlaps):
        return None
    costs = cv2.matchTemplate(pixels, target, cv2.TM_SQDIFF, mask=known.astype(np.uint8))
    costs[(overlaps != 0) | ~np.isfinite(costs)] = np.inf
    row, col = np.unravel_index(np.argmin(costs), costs.shape)
    if not np.isfinite(costs[row, col]):
        return None

    donor = pixels[row:row + th, col:col + tw]
    boundary = target[known]
    delta = boundary - donor[known]
    bias = np.clip(np.median(delta, axis=0), -8, 8)
    error = np.sqrt(np.mean(np.square(delta - bias)))
    if error > np.clip(np.std(boundary, axis=0).mean() * 0.38, 3, 10):
        return None
    return (donor[target_hole] + bias).astype(np.float32)


def _structure_fill(pixels: np.ndarray, selected: np.ndarray, distance: np.ndarray) -> np.ndarray:
    """Continue a coherent edge across the mask, with Telea as a local fallback."""
    mask = selected.astype(np.uint8) * 255
    result = np.column_stack([
        cv2.inpaint(np.rint(channel).astype(np.uint8), mask, 3, cv2.INPAINT_TELEA)[selected]
        for channel in np.moveaxis(pixels, 2, 0)
    ])
    if selected.size > MAX_ROTATED_PIXELS:
        return result
    band = (distance >= 2) & (distance <= 12)
    # RGB and alpha both carry useful edges. The sum of their structure tensors
    # gives one common direction so colors and transparency stay registered.
    dx = cv2.Sobel(pixels, cv2.CV_32F, 1, 0)[band].reshape(-1)
    dy = cv2.Sobel(pixels, cv2.CV_32F, 0, 1)[band].reshape(-1)
    xx, xy, yy = np.dot(dx, dx), np.dot(dx, dy), np.dot(dy, dy)
    if not len(dx) or (xx + yy) < len(dx) * 48 or hypot(xx - yy, 2 * xy) < 0.84 * (xx + yy):
        return result
    # The principal gradient is perpendicular to the edge to be continued.
    angle = degrees(atan2(2 * xy, xx - yy) / 2) + 90
    return _continue_edge(pixels, selected, angle, result)


def _continue_edge(pixels: np.ndarray, selected: np.ndarray, angle: float, fallback: np.ndarray) -> np.ndarray:
    height, width = selected.shape
    transform = cv2.getRotationMatrix2D((width / 2, height / 2), angle, 1)
    cosine, sine = abs(transform[0, 0]), abs(transform[0, 1])
    cols, rows = ceil(width * cosine + height * sine), ceil(height * cosine + width * sine)
    if rows * cols > MAX_ROTATED_PIXELS:
        return fallback
    transform[:, 2] += ((cols - width) / 2, (rows - height) / 2)
    valid = cv2.warpAffine((~selected).astype(np.float32), transform, (cols, rows)) > 0.999
    rotated = cv2.warpAffine(pixels, transform, (cols, rows)).reshape(rows, cols, pixels.shape[2])
    indices = np.arange(cols)
    left = np.maximum.accumulate(np.where(valid, indices, -1), axis=1)
    right = np.minimum.accumulate(np.where(valid, indices, cols)[:, ::-1], axis=1)[:, ::-1]
    row_indices = np.arange(rows)[:, None]
    fraction = ((indices - left) / np.maximum(right - left, 1)).astype(np.float32)[..., None]
    leading = rotated[row_indices, np.maximum(left, 0)]
    trailing = rotated[row_indices, np.minimum(right, cols - 1)]
    interpolated = leading + (trailing - leading) * fraction
    inverse = cv2.invertAffineTransform(transform)
    supported = cv2.warpAffine(((left >= 0) & (right < cols)).astype(np.float32), inverse, (width, height))
    aligned = cv2.warpAffine(interpolated, inverse, (width, height)).reshape(pixels.shape)
    return np.where(supported[selected, None] > 0.999, aligned[selected], fallback)
