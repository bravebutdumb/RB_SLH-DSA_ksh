WOTS_HASH = 0
WOTS_PK = 1
TREE = 2
FORS_TREE = 3
FORS_ROOTS = 4
WOTS_PRF = 5
FORS_PRF = 6

ADDR_TYPE_TO_ID: dict[str, int] = {
    "WOTS_HASH": WOTS_HASH,
    "WOTS_PK": WOTS_PK,
    "TREE": TREE,
    "FORS_TREE": FORS_TREE,
    "FORS_ROOTS": FORS_ROOTS,
    "WOTS_PRF": WOTS_PRF,
    "FORS_PRF": FORS_PRF
}

ID_TO_ADDR_TYPE: dict[int, str] = {v: k for k, v in ADDR_TYPE_TO_ID.items()}

class ADRS:
    def __init__(self):
        self.adrs = bytearray(32)
    def setLayerAddress(self, l):
        self.adrs[0:4] = l.to_bytes(4,'big')
    def setTreeAddress(self, t):
        self.adrs[4:16] = t.to_bytes(12,'big')
    def setTypeAndClear(self, Y):
        self.adrs[16:20] = ADDR_TYPE_TO_ID[Y].to_bytes(4,'big')
        self.adrs[20:32] = 0
    def setKeyPairAddress(self, i):
        self.adrs[20:24] = i.to_bytes(4,'big')
    def setTreeHeight(self, i):
        self.adrs[24:28] = i.to_bytes(4,'big')
    def setHashAddress(self, i):
        self.adrs[28:32] = i.to_bytes(4,'big')
    def setTreeIndex(self, i):
        self.adrs[28:32] = i.to_bytes(4,'big')
    def getKeyPairAddress(self):
        return int.from_bytes(self.adrs[20:24],'big')
    def getTreeIndex(self):
        return int.from_bytes(self.adrs[28:32],'big')
