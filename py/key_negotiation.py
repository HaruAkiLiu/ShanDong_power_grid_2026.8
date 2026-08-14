# -*- coding: utf-8 -*-
import gm_crypto
import nodes_config


class NodeIdentity:
    def __init__(self, node_key: str):
        #node_key 取 nodes_config.NODES 的键，如 'center' 或 'edge_1'
        cfg = nodes_config.NODES[node_key]
        self.key = node_key
        self.role = cfg["role"]
        self.name = cfg["name"]
        self.address = cfg["address"].lower()

        priv_path = nodes_config.pem_path(self.address, public=False)
        pub_path = nodes_config.pem_path(self.address, public=True)
        self.priv_hex, self.pub_hex = gm_crypto.parse_pem_private(priv_path)

        derived = gm_crypto.pubkey_to_address(self.pub_hex)
        assert derived == self.address, (
            f"PEM 地址不一致：配置 {self.address}，实际派生 {derived}"
        )

    def __repr__(self):
        return f"<NodeIdentity {self.key} {self.role} {self.address}>"

KEY_REGISTRY_GETKEY_ABI = [{
    "type": "function",
    "name": "getKey",
    "inputs": [{"name": "node", "type": "address"}],
    "outputs": [
        {"name": "publicKey", "type": "bytes"},
        {"name": "registeredAt", "type": "uint256"},
        {"name": "lastRenewedAt", "type": "uint256"},
        {"name": "validUntil", "type": "uint256"},
        {"name": "revoked", "type": "bool"},
    ],
    "stateMutability": "view",
}]


def fetch_peer_public_key(sdk, key_registry_address: str, peer_address: str) -> str:
    from bcos3sdk.bcos3client import Bcos3Client
    resp = sdk.call(key_registry_address, KEY_REGISTRY_GETKEY_ABI,
                    "getKey", [peer_address])
    result = resp.get("result", resp) if isinstance(resp, dict) else resp
    public_key_hex = result[0]
    if isinstance(public_key_hex, str) and public_key_hex.startswith("0x"):
        public_key_hex = public_key_hex[2:]
    return public_key_hex

def edge_encrypt_for_step3(edge: NodeIdentity, center_pub_hex: str,
                           request_id_hex: str, confidential_data: bytes) -> dict:
    return gm_crypto.envelope_encrypt(
        plaintext=confidential_data,
        request_id_hex=request_id_hex,
        sender_priv_hex=edge.priv_hex,
        sender_pub_hex=edge.pub_hex,
        sender_addr=edge.address,
        receiver_pub_hex=center_pub_hex,
        receiver_addr=nodes_config.CENTER,
        direction="step3",
    )


def center_decrypt_step3(center: NodeIdentity, edge_pub_hex: str,
                         envelope: dict) -> bytes:
    return gm_crypto.envelope_decrypt(envelope, center.priv_hex, edge_pub_hex)

def center_encrypt_for_step4(center: NodeIdentity, requester_pub_hex: str,
                             requester_addr: str, request_id_hex: str,
                             result_data: bytes) -> dict:
    return gm_crypto.envelope_encrypt(
        plaintext=result_data,
        request_id_hex=request_id_hex,
        sender_priv_hex=center.priv_hex,
        sender_pub_hex=center.pub_hex,
        sender_addr=center.address,
        receiver_pub_hex=requester_pub_hex,
        receiver_addr=requester_addr,
        direction="step4",
    )


def edge_decrypt_step4(edge: NodeIdentity, center_pub_hex: str,
                       envelope: dict) -> bytes:
    return gm_crypto.envelope_decrypt(envelope, edge.priv_hex, center_pub_hex)
