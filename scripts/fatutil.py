import struct
class Fat16:
    def __init__(self, path, writable=False):
        self.path = str(path)
        self.f = open(self.path, 'r+b' if writable else 'rb')
        self.bs = self.f.read(512); b = self.bs
        self.part_off = 0
        if b[510:512] != b'\x55\xaa' or b[54:62] != b'FAT16   ':
            self.f.seek(0); mbr = self.f.read(512)
            if mbr[510:512] == b'\x55\xaa':
                ofs = struct.unpack_from('<I', mbr, 0x1BE+8)[0]*512
                if ofs:
                    self.part_off = ofs; self.f.seek(ofs); self.bs = self.f.read(512); b = self.bs
        self.bps = struct.unpack_from('<H', b, 11)[0]; self.spc = b[13]
        self.res = struct.unpack_from('<H', b, 14)[0]; self.nfats = b[16]
        self.root_entries = struct.unpack_from('<H', b, 17)[0]; self.fatsz = struct.unpack_from('<H', b, 22)[0]
        self.fat_off = self.part_off + self.bps * self.res
        self.root_off = self.part_off + self.bps * (self.res + self.nfats * self.fatsz)
        self.root_size = self.root_entries * 32
        self.data_off = self.root_off + self.root_size
        self.cluster_size = self.bps * self.spc
        self.num_clusters = self.fatsz * (self.bps // 2) - 2
    def close(self): self.f.close()
    def _read_at(self, off, n): self.f.seek(off); return self.f.read(n)
    def _write_at(self, off, data): self.f.seek(off); self.f.write(data)
    def fat_get(self, c): return struct.unpack_from('<H', self._read_at(self.fat_off + c*2, 2), 0)[0]
    def fat_set(self, c, val):
        for i in range(self.nfats):
            self._write_at(self.fat_off + i*self.fatsz*self.bps + c*2, struct.pack('<H', val))
    def cluster_off(self, c): return self.data_off + (c - 2) * self.cluster_size
    def entries(self):
        raw = self._read_at(self.root_off, self.root_size); out=[]
        for i in range(self.root_entries):
            e = raw[i*32:(i+1)*32]
            if e[0] == 0: break
            if e[0] == 0xE5 or e[11] == 0x0F: continue
            name = e[:8].decode('latin1').rstrip(' '); ext = e[8:11].decode('latin1').rstrip(' ')
            full = name + ('.' + ext if ext else '')
            out.append((i, full, e[11], struct.unpack_from('<I', e, 28)[0], struct.unpack_from('<H', e, 26)[0], e))
        return out
    def find(self, name):
        chunks = name.upper().split('.')
        n83 = (chunks[0][:8].ljust(8) + (chunks[1][:3].ljust(3) if len(chunks)>1 else '   ')).encode('latin1')
        for i, full, attr, size, fc, e in self.entries():
            if e[:11] == n83: return i, full, attr, size, fc, e
        return None
    def read_file(self, name):
        ent = self.find(name)
        if not ent: return None
        i, full, attr, size, fc, e = ent
        data = bytearray(); c = fc
        while 2 <= c < 0xFFF8 and len(data) < size:
            data += self._read_at(self.cluster_off(c), self.cluster_size); c = self.fat_get(c)
        return bytes(data[:size])
    def find_free_clusters(self, n):
        free=[]
        for c in range(2, self.num_clusters + 2):
            if self.fat_get(c) == 0:
                free.append(c)
                if len(free) >= n: break
        return free
    def delete(self, name):
        ent = self.find(name)
        if not ent: return False
        i, full, attr, size, fc, e = ent; c = fc
        while 2 <= c < 0xFFF8:
            nxt = self.fat_get(c); self.fat_set(c, 0); c = nxt
        self._write_at(self.root_off + i*32, b'\xe5'); return True
    def add_file(self, name, data, overwrite=True):
        name = name.upper(); chunks = name.split('.')
        n83 = (chunks[0][:8].ljust(8) + (chunks[1][:3].ljust(3) if len(chunks)>1 else '   ')).encode('latin1')
        if self.find(name) and overwrite: self.delete(name)
        raw = self._read_at(self.root_off, self.root_size); slot = None
        for i in range(self.root_entries):
            if raw[i*32] in (0, 0xE5): slot = i; break
        if slot is None: raise RuntimeError("root full")
        nclus = max(1, (len(data) + self.cluster_size - 1)//self.cluster_size)
        clus = self.find_free_clusters(nclus)
        if len(clus) < nclus: raise RuntimeError("not enough space")
        for j, c in enumerate(clus):
            self.fat_set(c, clus[j+1] if j+1 < len(clus) else 0xFFFF)
            chunk = data[j*self.cluster_size:(j+1)*self.cluster_size]
            chunk += b'\x00' * (self.cluster_size - len(chunk))
            self._write_at(self.cluster_off(c), chunk)
        e = bytearray(32); e[0:11] = n83; e[11] = 0x20
        e[14:16] = struct.pack('<H', (12<<11)); e[16:18] = struct.pack('<H', ((2026-1980)<<9)|(12<<5)|26)
        e[22:24] = e[14:16]; e[24:26] = e[16:18]
        struct.pack_into('<H', e, 26, clus[0]); struct.pack_into('<I', e, 28, len(data))
        self._write_at(self.root_off + slot*32, bytes(e)); return clus[0]
