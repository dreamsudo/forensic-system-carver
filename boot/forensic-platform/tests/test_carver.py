from forensic_platform.carving.validators import FileValidator

def test_carver_validation_zip(tmp_path):
    fake_zip = tmp_path / "fake.zip"
    fake_zip.write_bytes(b"Not a zip file")
    assert FileValidator.validate(str(fake_zip), "zip") is False
    
    real_zip = tmp_path / "real.zip"
    real_zip.write_bytes(b"PK\x03\x04\x00\x00")
    assert FileValidator.validate(str(real_zip), "zip") is True
