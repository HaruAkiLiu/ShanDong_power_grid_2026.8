# -*- coding: utf-8 -*-
"""国密（SM2/SM3/SM4）密码学原语 —— 数字信封 + 签名的链下数据保护。

本模块是"密钥协商"的核心，全部在链下完成，不依赖 FISCO SDK，可独立测试。

面向 gmssl 3.2.2，以下约定均已用 FISCO 真实账户实测验证：
  - SM2 私钥/公钥为 16 进制字符串：私钥 64 字符，公钥 128 字符（X||Y，不含 04 前缀）
  - SM4 的 key / iv 为 bytes（各 16 字节）
  - sm3.sm3_hash 入参为 list[int]，返回 64 字符 hex
  - sign_with_sm3 返回 128 字符 hex（裸 r||s），verify_with_sm3 接受 (hex, bytes)

加密方向与业务流程的对应（一次请求两个独立密钥，天然不同）：
  - step3（数据提供方边缘 -> 中心）：保护边缘提交的涉密密文
  - step4（中心 -> 请求方边缘）：保护 agent 返回的处理结果
"""

import base64
import os

from gmssl import sm2, sm3, sm4


# ============================ 密钥解析 ============================

def parse_pem_private(path):
    txt = open(path).read()
    der = base64.b64decode("".join(txt.splitlines()[1:-1]))
    i = der.index(b"\x04\x20")
    priv = der[i + 2:i + 34].hex()
    point = der[-65:]
    pub = point[1:].hex()
    return priv, pub


def parse_pem_public(path):
    txt = open(path).read()
    der = base64.b64decode("".join(txt.splitlines()[1:-1]))
    point = der[-65:]
    return point[1:].hex()


def pubkey_to_address(pub_hex):
    pub = bytes.fromhex(pub_hex)
    h = sm3.sm3_hash(list(pub))
    return "0x" + h[-40:]

def sm3_hash(data: bytes) -> str:
    return sm3.sm3_hash(list(data))


def generate_sm4_key():
    return os.urandom(16), os.urandom(16)


def sm4_encrypt(key: bytes, iv: bytes, plaintext: bytes) -> bytes:
    c = sm4.CryptSM4()
    c.set_key(key, sm4.SM4_ENCRYPT)
    return c.crypt_cbc(iv, plaintext)


def sm4_decrypt(key: bytes, iv: bytes, ciphertext: bytes) -> bytes:
    c = sm4.CryptSM4()
    c.set_key(key, sm4.SM4_DECRYPT)
    return c.crypt_cbc(iv, ciphertext)

def sm2_encrypt(receiver_pub_hex: str, data: bytes) -> bytes:
    return sm2.CryptSM2(private_key="", public_key=receiver_pub_hex).encrypt(data)


def sm2_decrypt(priv_hex: str, data: bytes) -> bytes:
    return sm2.CryptSM2(private_key=priv_hex, public_key="").decrypt(data)


def sm2_sign(priv_hex: str, pub_hex: str, data: bytes) -> str:
    return sm2.CryptSM2(private_key=priv_hex, public_key=pub_hex).sign_with_sm3(data)


def sm2_verify(pub_hex: str, signature: str, data: bytes) -> bool:
    return sm2.CryptSM2(private_key="", public_key=pub_hex).verify_with_sm3(signature, data)

def build_sign_message(ciphertext: bytes, request_id_hex: str,
                       sender_addr: str, receiver_addr: str, direction: str) -> bytes:
    """构造签名对象（密文摘要 + 上下文）。
    发送方与接收方必须用同一函数得到一致字节，否则验签失败。
    :param ciphertext:    SM4 密文 bytes
    :param request_id_hex: 请求标识，64 字符 hex（bytes32）
    :param sender_addr:   '0x...' 小写
    :param receiver_addr: '0x...' 小写
    :param direction:     'step3' 或 'step4'
    """
    digest = sm3_hash(ciphertext)
    msg = "|".join([
        digest,
        request_id_hex.lower(),
        sender_addr.lower(),
        receiver_addr.lower(),
        direction,
    ])
    return msg.encode("utf-8")


def envelope_encrypt(plaintext: bytes, request_id_hex: str,
                     sender_priv_hex: str, sender_pub_hex: str, sender_addr: str,
                     receiver_pub_hex: str, receiver_addr: str, direction: str) -> dict:
    key, iv = generate_sm4_key()
    ciphertext = sm4_encrypt(key, iv, plaintext)
    wrapped_key = sm2_encrypt(receiver_pub_hex, key)

    sign_msg = build_sign_message(
        ciphertext, request_id_hex, sender_addr, receiver_addr, direction)
    signature = sm2_sign(sender_priv_hex, sender_pub_hex, sign_msg)

    return {
        "version": 1,
        "request_id": request_id_hex.lower(),
        "sender": sender_addr.lower(),
        "receiver": receiver_addr.lower(),
        "direction": direction,
        "sm4_key_wrapped": wrapped_key.hex(),
        "iv": iv.hex(),
        "ciphertext": ciphertext.hex(),
        "signature": signature,
    }


def envelope_decrypt(envelope: dict, receiver_priv_hex: str, sender_pub_hex: str) -> bytes:
    ciphertext = bytes.fromhex(envelope["ciphertext"])

    sign_msg = build_sign_message(
        ciphertext,
        envelope["request_id"],
        envelope["sender"],
        envelope["receiver"],
        envelope["direction"],
    )
    if not sm2_verify(sender_pub_hex, envelope["signature"], sign_msg):
        raise ValueError("签名校验失败：有内鬼终止交易")

    key = sm2_decrypt(receiver_priv_hex, bytes.fromhex(envelope["sm4_key_wrapped"]))
    iv = bytes.fromhex(envelope["iv"])
    return sm4_decrypt(key, iv, ciphertext)
