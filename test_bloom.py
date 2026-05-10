import struct
import hashlib

class SimpleBloom:
    def __init__(self, path):
        self.bitarray = None
        self.m = 0
        self.k = 0
        self._load(path)
    def _load(self, path):
        with open(path, "rb") as f:
            data = f.read()
        if len(data) < 12:
            return
        self.m = struct.unpack_from(">Q", data, 0)[0]
        self.k = struct.unpack_from(">I", data, 8)[0]
        self.bitarray = bytearray(data[12:])
    def _get_bit(self, idx):
        byte_idx = idx // 8
        bit_idx = idx % 8
        if byte_idx >= len(self.bitarray):
            return False
        return bool(self.bitarray[byte_idx] & (1 << bit_idx))
    def check(self, value: str) -> bool:
        if self.bitarray is None or self.m == 0:
            return False
        h1 = int(hashlib.md5(value.encode()).hexdigest(), 16)
        h2 = int(hashlib.sha1(value.encode()).hexdigest(), 16)
        for i in range(self.k):
            idx = (h1 + i * h2) % self.m
            if not self._get_bit(idx):
                return False
        return True

# EICAR hashes (lowercase)
md5 = "44d88612fea8a8f36de82e1278abb02f"
sha1 = "3395856ce81f2b7382dee72602f798b642f14140"
sha256 = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"

print("Loading bloom filters...")
bloom_md5 = SimpleBloom(r"C:\ThreatMind\signatures\hypatia-md5-bloom.bin")
bloom_sha1 = SimpleBloom(r"C:\ThreatMind\signatures\hypatia-sha1-bloom.bin")
bloom_sha256 = SimpleBloom(r"C:\ThreatMind\signatures\hypatia-sha256-bloom.bin")

print("MD5 check:", bloom_md5.check(md5))
print("SHA1 check:", bloom_sha1.check(sha1))
print("SHA256 check:", bloom_sha256.check(sha256))