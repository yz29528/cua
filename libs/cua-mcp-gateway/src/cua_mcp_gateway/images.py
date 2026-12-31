"""Automatic screenshot downscaling and payload capping for remote MCP links."""

from __future__ import annotations

import base64
import io
from dataclasses import dataclass
from typing import Literal

from PIL import Image

ImageFormat = Literal["jpeg", "webp"]


@dataclass(frozen=True)
class CompressionStats:
    original_bytes: int
    compressed_bytes: int
    original_size: tuple[int, int]
    final_size: tuple[int, int]
    mime_type: str
    quality: int
    reencoded: bool


def compress_base64_image(
    data_b64: str,
    mime_type: str,
    *,
    max_dim: int = 1280,
    target_format: ImageFormat = "jpeg",
    quality: int = 75,
    max_bytes: int = 350_000,
) -> tuple[str, str, CompressionStats]:
    """Downscale and re-encode a base64 image if it exceeds size/dimension limits.

    Returns (new_b64, new_mime_type, stats).
    """
    raw = base64.b64decode(data_b64)
    original_bytes = len(raw)

    with Image.open(io.BytesIO(raw)) as img:
        orig_w, orig_h = img.size
        longest = max(orig_w, orig_h)
        target_mime = "image/webp" if target_format == "webp" else "image/jpeg"

        # Fast path: already small enough and matching desired format
        if (
            longest <= max_dim
            and original_bytes <= max_bytes
            and mime_type.lower() == target_mime
        ):
            return (
                data_b64,
                mime_type,
                CompressionStats(
                    original_bytes=original_bytes,
                    compressed_bytes=original_bytes,
                    original_size=(orig_w, orig_h),
                    final_size=(orig_w, orig_h),
                    mime_type=mime_type,
                    quality=quality,
                    reencoded=False,
                ),
            )

        work = img.copy()
        if longest > max_dim:
            scale = max_dim / float(longest)
            new_size = (max(1, int(round(orig_w * scale))), max(1, int(round(orig_h * scale))))
            work = work.resize(new_size, Image.Resampling.LANCZOS)

        if target_format == "jpeg" and work.mode not in {"RGB", "L"}:
            # Composite transparency over white background for JPEG
            if work.mode in {"RGBA", "LA"} or (work.mode == "P" and "transparency" in work.info):
                rgba = work.convert("RGBA")
                bg = Image.new("RGB", rgba.size, (255, 255, 255))
                bg.paste(rgba, mask=rgba.split()[-1])
                work = bg
            else:
                work = work.convert("RGB")
        elif target_format == "webp" and work.mode not in {"RGB", "RGBA"}:
            work = work.convert("RGB")

        pil_fmt = "WEBP" if target_format == "webp" else "JPEG"
        current_quality = quality
        out_bytes = b""

        # Iteratively lower quality / gently downscale if payload still exceeds max_bytes
        for _ in range(5):
            buf = io.BytesIO()
            save_kwargs: dict[str, object] = {"quality": current_quality}
            if pil_fmt == "JPEG":
                save_kwargs["optimize"] = True
            else:
                save_kwargs["method"] = 4
            work.save(buf, format=pil_fmt, **save_kwargs)
            out_bytes = buf.getvalue()
            if len(out_bytes) <= max_bytes or current_quality <= 35:
                break
            current_quality = max(35, current_quality - 12)

        if len(out_bytes) > max_bytes and max(work.size) > 720:
            shrink = 0.75
            work = work.resize(
                (max(1, int(work.width * shrink)), max(1, int(work.height * shrink))),
                Image.Resampling.LANCZOS,
            )
            buf = io.BytesIO()
            work.save(buf, format=pil_fmt, quality=max(35, current_quality))
            out_bytes = buf.getvalue()

        new_b64 = base64.b64encode(out_bytes).decode("ascii")
        return (
            new_b64,
            target_mime,
            CompressionStats(
                original_bytes=original_bytes,
                compressed_bytes=len(out_bytes),
                original_size=(orig_w, orig_h),
                final_size=work.size,
                mime_type=target_mime,
                quality=current_quality,
                reencoded=True,
            ),
        )
