import math
import hashlib

# SLH-DSA-SHAKE-128f parameters
N = 16
H = 66
D = 22
H_PRIME = H // D

A = 6
K = 33

LG_W = 4
W = 1 << LG_W

M = 34
M_LEN = 34

# WOTS+ parameters
LEN_1 = math.ceil((8 * N) / LG_W)
LEN_2 = math.floor(math.log(LEN_1 * (W - 1), W)) + 1

LEN = LEN_1 + LEN_2

WOTS_PK_SIZE = N
WOTS_SIG_SIZE = LEN * N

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
    def setChainAddress(self, i):
        self.adrs[24:28] = i.to_bytes(4, 'big') # utilizes same space for treeHeight
    def copy(self): #WOTS+ address copy function
        new_adrs = ADRS()
        new_adrs.adrs = self.adrs.copy()
        return new_adrs


def base_w(X: bytes, lg_w: int, out_len: int): # split X into lg_w bit * out_len blocks
    total_bits = len(X) * 8
    value = int.from_bytes(X, "big")

    mask = (1 << lg_w) - 1 #make mask for lg_w bit lengths -> if lg_w = 8, then (1 << lg_w) = 0b 0001 0000 -> (1 << lg_w) - 1 = 0b 0000 1111

    if out_len * lg_w > total_bits: 
        raise ValueError("Insufficient input bits")

    result = [] #a list to contain lg_w bits bytearray of out_len numbers

    for i in range(out_len):
        shift = total_bits - (i + 1) * lg_w #make shifts for one block
        digit = (value >> shift) & mask #making one block with mask and shift
        result.append(digit) #adding it into the list

    return result


# every sufficiant WOTS+ functions for hash chaining... idk???
def H_msg(R: bytes, PK_seed: bytes,
          PK_root: bytes, M: bytes) -> bytes:

    data = R + PK_seed + PK_root + M
    return hashlib.shake_256(data).digest(8 * M_LEN)

def PRF(PK_seed: bytes, SK_seed: bytes,
        adrs: ADRS) -> bytes: #used for making secret values

    data = PK_seed + bytes(adrs.adrs) + SK_seed
    return hashlib.shake_256(data).digest(8 * N)

def PRF_msg(SK_prf: bytes, opt_rand: bytes,
            M: bytes) -> bytes:

    data = SK_prf + opt_rand + M
    return hashlib.shake_256(data).digest(8 * N)


def F(PK_seed: bytes, adrs: ADRS,
      M1: bytes) -> bytes:

    data = PK_seed + bytes(adrs.adrs) + M1
    return hashlib.shake_256(data).digest(8 * N)


def H(PK_seed: bytes, adrs: ADRS,
      M2: bytes) -> bytes:

    data = PK_seed + bytes(adrs.adrs) + M2
    return hashlib.shake_256(data).digest(8 * N)


def T_l(PK_seed: bytes, adrs: ADRS,
        M_l: bytes) -> bytes:

    data = PK_seed + bytes(adrs.adrs) + M_l
    return hashlib.shake_256(data).digest(8 * N)

def Chain(X: bytes, i: int, s: int,
          PK_seed: bytes, adrs: ADRS) -> bytes: #the great hash chaining function

    if i < 0 or s < 0 or i + s > W - 1:
        raise ValueError("Invalid chain range")

    tmp = X
    chain_adrs = adrs.copy()

    for j in range(i, i + s):
        chain_adrs.setHashAddress(j)

        tmp = F(
            PK_seed,
            chain_adrs,
            tmp
        )

    return tmp

def make_typed_adrs(adrs: ADRS, addr_type: str):

    keypair = adrs.getKeyPairAddress()

    new_adrs = adrs.copy()
    new_adrs.setTypeAndClear(addr_type)
    new_adrs.setKeyPairAddress(keypair)

    return new_adrs

def wots_pkGen(SK_seed: bytes,
               PK_seed: bytes,
               adrs: ADRS) -> bytes:

    tmp = []

    #1. WOTS_PRF address generation
    sk_adrs = make_typed_adrs(adrs, "WOTS_PRF")

    #2. WOTS_HASH address gen
    hash_adrs = make_typed_adrs(adrs, "WOTS_HASH")

    for i in range(LEN):

        #3. generating secret val for i th chain 
        sk_adrs.setChainAddress(i)

        sk = PRF(PK_seed, SK_seed, sk_adrs)

        #4. generating last val for i th chain 
        hash_adrs.setChainAddress(i)

        value = Chain(sk, 0, W - 1, PK_seed, hash_adrs)

        tmp.append(value)

    #5. gen address for pk compression
    pk_adrs = make_typed_adrs(adrs, "WOTS_PK")

    #6. compress every output from the chain
    pk = T_l(PK_seed, pk_adrs, b"".join(tmp))

    return pk

def wots_message_digits(M: bytes): #i have no idea

    if len(M) != N:
        raise ValueError("Invalid message length")

    # 1. 메시지를 Base-w로 변환
    msg = base_w(M, LG_W, LEN_1)

    # 2. Checksum 계산
    csum = 0

    for digit in msg:
        csum += W - 1 - digit

    # 3. Checksum을 왼쪽으로 이동
    shift = (8 - ((LEN_2 * LG_W) % 8)) % 8

    csum <<= shift

    # 4. Checksum을 바이트 배열로 변환
    csum_bytes_len = math.ceil((LEN_2 * LG_W) / 8)

    csum_bytes = csum.to_bytes(
        csum_bytes_len,
        "big"
    )

    # 5. Checksum을 Base-w로 변환
    csum_digits = base_w(
        csum_bytes,
        LG_W,
        LEN_2
    )

    # 6. 메시지 숫자와 Checksum 결합
    return msg + csum_digits

def wots_sign(M: bytes,
              SK_seed: bytes,
              PK_seed: bytes,
              adrs: ADRS) -> bytes:

    # 1. 메시지와 Checksum을 Base-w로 변환
    msg = wots_message_digits(M)

    # 2. WOTS_PRF 주소 생성
    sk_adrs = make_typed_adrs(adrs, "WOTS_PRF")

    # 3. WOTS_HASH 주소 생성
    hash_adrs = make_typed_adrs(adrs, "WOTS_HASH")

    sig = []

    for i in range(LEN):

        # 4. i번째 비밀값 생성
        sk_adrs.setChainAddress(i)

        sk = PRF(
            PK_seed,
            SK_seed,
            sk_adrs
        )

        # 5. 메시지 숫자만큼 Chain 수행
        hash_adrs.setChainAddress(i)

        value = Chain(
            sk,
            0,
            msg[i],
            PK_seed,
            hash_adrs
        )

        sig.append(value)

    # 6. 35개의 서명 요소를 하나의 바이트 배열로 결합
    return b"".join(sig)

def wots_pkFromSig(sig: bytes,
                   M: bytes,
                   PK_seed: bytes,
                   adrs: ADRS) -> bytes:

    if len(sig) != WOTS_SIG_SIZE:
        raise ValueError("Invalid WOTS+ signature length")

    # 1. 메시지와 Checksum 변환
    msg = wots_message_digits(M)

    # 2. 서명을 35개의 16바이트 요소로 분리
    sig_parts = [
        sig[i * N:(i + 1) * N]
        for i in range(LEN)
    ]

    # 3. WOTS_HASH 주소 생성
    hash_adrs = make_typed_adrs(adrs, "WOTS_HASH")

    tmp = []

    for i in range(LEN):

        # 4. i번째 체인 주소 설정
        hash_adrs.setChainAddress(i)

        # 5. 남은 Chain 수행
        value = Chain(
            sig_parts[i],
            msg[i],
            W - 1 - msg[i],
            PK_seed,
            hash_adrs
        )

        tmp.append(value)

    # 6. WOTS_PK 주소 생성
    pk_adrs = make_typed_adrs(adrs, "WOTS_PK")

    # 7. 공개키 요소들을 압축
    pk = T_l(
        PK_seed,
        pk_adrs,
        b"".join(tmp)
    )

    return pk


######################################################
########################(test)########################
######################################################
# 테스트용 시드
SK_seed = bytes(range(N))
PK_seed = bytes(range(N, 2 * N))

# 테스트 메시지
M = bytes(range(N))

# ADRS 생성
adrs = ADRS()

adrs.setLayerAddress(0)
adrs.setTreeAddress(0)
adrs.setTypeAndClear("WOTS_HASH")
adrs.setKeyPairAddress(0)

# 1. 공개키 생성
pk1 = wots_pkGen(
    SK_seed,
    PK_seed,
    adrs
)

# 2. 서명 생성
sig = wots_sign(
    M,
    SK_seed,
    PK_seed,
    adrs
)

# 3. 서명으로부터 공개키 복원
pk2 = wots_pkFromSig(
    sig,
    M,
    PK_seed,
    adrs
)

# 결과 확인
print("Public Key 1:", pk1.hex())
print("Signature:", sig.hex())
print("Public Key 2:", pk2.hex())

print("Signature Size:", len(sig))
print("Public Key Size:", len(pk1))

print("Verification:", pk1 == pk2)