class FileValidator:
    """Validates carved files to drop false positives."""
    @staticmethod
    def validate(path: str, ext: str) -> bool:
        ext = ext.lower()
        if ext in ["jpg", "jpeg", "png", "bmp", "gif"]:
            try:
                from PIL import Image
                with Image.open(path) as img:
                    img.verify()
                return True
            except Exception:
                return False
        elif ext == "zip":
            with open(path, "rb") as f:
                return f.read(4) == b"PK\x03\x04"
        elif ext == "pdf":
            with open(path, "rb") as f:
                return f.read(4) == b"%PDF"
        return True # Accept unknown types
