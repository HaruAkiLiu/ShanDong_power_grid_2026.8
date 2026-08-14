# -*- coding: utf-8 -*-
"""打印 5 个节点的地址 + 公钥 hex，供部署/注册 KeyRegistry 时复制。

运行：python3 py/export_pubkeys.py
依赖：gmssl（pip install gmssl）
"""

import sys
import os

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import gm_crypto
import nodes_config

print("=" * 80)
print("节点\t\t地址\t\t\t\t公钥 hex（64字节，registerKey 用）")
print("=" * 80)
for key in ["center", "edge_1", "edge_2", "edge_3", "edge_4"]:
    addr = nodes_config.NODES[key]["address"]
    name = nodes_config.NODES[key]["name"]
    pub = gm_crypto.parse_pem_public(nodes_config.pem_path(addr, public=True))
    # 自检：公钥派生地址 == 配置地址
    assert gm_crypto.pubkey_to_address(pub) == addr, f"{key} 公钥与地址不匹配"
    print(f"[{key}] {name}")
    print(f"  {addr}")
    print(f"  {pub}")
    print("-" * 80)

print()
print("部署 KeyRegistry 时，构造函数参数（5 个地址，按顺序）：")
for key in ["center", "edge_1", "edge_2", "edge_3", "edge_4"]:
    print(nodes_config.NODES[key]["address"])
