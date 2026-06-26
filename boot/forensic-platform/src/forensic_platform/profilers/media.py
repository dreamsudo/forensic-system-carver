import os
from typing import Dict, Any

class MediaProfiler:
    @staticmethod
    def profile(path: str) -> Dict[str, Any]:
        rec: Dict[str, Any] = {"path": path, "name": os.path.basename(path), "size": os.path.getsize(path), "ahash": ""}
        try:
            from PIL import Image, ExifTags
            with Image.open(path) as im:
                rec["width"] = im.width
                rec["height"] = im.height
                
                img = im.convert("L").resize((8, 8))
                pixels = list(img.getdata())
                avg = sum(pixels) / len(pixels)
                rec["ahash"] = "".join("1" if p >= avg else "0" for p in pixels)

                exif = im.getexif()
                if exif:
                    tags = {ExifTags.TAGS.get(k, str(k)): v for k, v in exif.items()}
                    rec["make"] = str(tags.get("Make", ""))
                    rec["model"] = str(tags.get("Model", ""))
        except Exception:
            pass
        return rec
