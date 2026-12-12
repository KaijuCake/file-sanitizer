"""Run the fixed-size Carve LaMa ONNX export on a local CPU."""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path

import cv2
import numpy as np
from PIL import Image

MODEL_SIZE = 512


@lru_cache(maxsize=1)
def _session(model: Path):
    try:
        import onnxruntime
    except ImportError as exc:
        raise RuntimeError("install file-sanitizer[image-repair,lama] to use a LaMa model") from exc

    settings = onnxruntime.SessionOptions()
    settings.intra_op_num_threads = 4
    session = onnxruntime.InferenceSession(str(model), sess_options=settings, providers=["CPUExecutionProvider"])
    expected = {"image": [3, MODEL_SIZE, MODEL_SIZE], "mask": [1, MODEL_SIZE, MODEL_SIZE]}
    actual = {node.name: node.shape[1:] for node in session.get_inputs() if node.type == "tensor(float)"}
    if actual != expected:
        raise ValueError("expected the Carve LaMa export with float32 image and mask inputs at 512x512")
    return session


def repair(im: Image.Image, mask: Image.Image, model: Path) -> Image.Image:
    """Composite the generated content only at the selected pixels."""
    if im.mode in ("LA", "RGBA") and im.getchannel("A").getextrema()[0] < 255:
        raise ValueError("LaMa repair requires an opaque image")
    x, y, right, bottom = mask.getbbox()
    if max(im.size) <= MODEL_SIZE:
        box = (0, 0, *im.size)
    else:
        context = max(128, min(384, max(right - x, bottom - y) // 2))
        box = max(0, x - context), max(0, y - context), min(im.width, right + context), min(im.height, bottom + context)
    source = im.crop(box)
    selection = mask.crop(box)
    scale = MODEL_SIZE / max(source.size)
    width, height = (max(1, round(dimension * scale)) for dimension in source.size)
    rgb = np.asarray(source.convert("RGB").resize((width, height), Image.Resampling.BICUBIC),
                     dtype=np.float32) / 255
    if scale < 1:
        # Keep even thin strokes when the image crop is larger than the model.
        coverage = cv2.resize(np.asarray(selection, dtype=np.float32), (width, height), interpolation=cv2.INTER_AREA)
        binary = cv2.dilate((coverage > 0).astype(np.uint8), np.ones((3, 3), np.uint8)).astype(bool)
    else:
        binary = np.asarray(selection.resize((width, height), Image.Resampling.NEAREST)) != 0
    if not binary.any() or binary.all():
        raise ValueError("LaMa needs both selected pixels and surrounding context at model resolution")
    margin_x, margin_y = MODEL_SIZE - width, MODEL_SIZE - height
    x, y = margin_x // 2, margin_y // 2
    padding = ((y, margin_y - y), (x, margin_x - x))
    rgb = np.pad(rgb, (*padding, (0, 0)), mode="symmetric")
    hole = np.pad(binary, padding, mode="symmetric")
    rgb[hole] = 0
    [prediction] = _session(model.resolve()).run(None, {
        "image": np.ascontiguousarray(rgb.transpose(2, 0, 1)[None]),
        "mask": hole[None, None].astype(np.float32),
    })
    if prediction.shape != (1, 3, MODEL_SIZE, MODEL_SIZE) or not np.isfinite(prediction).all():
        raise ValueError("LaMa returned an invalid image")
    cropped = prediction[0, :, y:y + height, x:x + width].transpose(1, 2, 0)
    rgb = np.clip(np.rint(cropped), 0, 255).astype(np.uint8)
    filled = Image.fromarray(rgb).resize(source.size, Image.Resampling.BICUBIC).convert(im.mode)
    im.paste(filled, box[:2], selection)
    return im
