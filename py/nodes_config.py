# -*- coding: utf-8 -*-

#PEM所在目录
PEM_DIR = "fisco/console/accounts_gm"

# 全部节点（含中心）
NODES = {
    "center": {
        "address": "0x1e56cd445c145481caa0a5732d0df718420c646e",
        "name": "中心/云端",
        "role": "center",
    },
    "edge_1": {
        "address": "0xaec2ee994c960aa45a8ee97f709a6cfe04598a19",
        "name": "鲁北风电节点",
        "role": "edge",
    },
    "edge_2": {
        "address": "0xce6c3adfcb51e3db93ff5951a68ca8a253b883b8",
        "name": "胶东光伏节点",
        "role": "edge",
    },
    "edge_3": {
        "address": "0xe02af758fbbb83873f3d1f8f9d867597a21afdca",
        "name": "工业负荷节点",
        "role": "edge",
    },
    "edge_4": {
        "address": "0xf90fbfdbc9accb9c8c57b1efc4e0c35280cab109",
        "name": "共享储能节点",
        "role": "edge",
    },
}

CENTER = NODES["center"]["address"]
EDGES = [NODES[k]["address"] for k in ["edge_1", "edge_2", "edge_3", "edge_4"]]
ALL_ADDRESSES = [CENTER] + EDGES


def pem_path(address: str, public: bool = False) -> str:
    #返回PEM 路径
    suffix = ".public.pem" if public else ".pem"
    return f"{PEM_DIR}/{address}{suffix}"


def address_by_key(key: str) -> str:
    return NODES[key]["address"]
