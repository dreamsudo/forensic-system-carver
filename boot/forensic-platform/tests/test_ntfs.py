from forensic_platform.filesystems.ntfs import NTFSParser

def test_ntfs_parser_invalid():
    assert NTFSParser.parse_file_record(b"JUNK" * 256, 0) is None

def test_ntfs_parser_valid_header():
    data = bytearray(1024)
    data[0:4] = b"FILE"
    data[0x10:0x12] = b"\x01\x00" # Seq 1
    data[0x12:0x14] = b"\x01\x00" # Link 1
    data[0x14:0x16] = b"\x38\x00" # Attr offset 56
    data[0x16:0x18] = b"\x01\x00" # Allocated
    data[56:60] = b"\xff\xff\xff\xff" # End marker
    
    rec = NTFSParser.parse_file_record(bytes(data), 1024)
    assert rec is not None
    assert rec["signature"] == "FILE"
    assert rec["allocated"] is True
