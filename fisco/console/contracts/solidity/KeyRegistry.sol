// SPDX-License-Identifier: MIT
pragma solidity >=0.4.24 <0.6.11;

/**
 * @title  公钥注册表（密钥协商配套合约）
 * @notice 面向 FISCO BCOS 2.11.0 联盟链（国密模式），5 个预注册节点。
 *
 * @dev    职责：把每个节点的 SM2 公钥"锚定"到链上，供链下密钥协商时"按交易拉取对方公钥"。
 *
 *          【与 TrustedDataExchange.sol 的关系】完全独立，不改动对方。公钥的生命周期
 *          （注册/续期/吊销/查询）全部在本合约，请求流程仍走 TrustedDataExchange。
 *
 *          【FISCO 2.x 的适配说明】2.x 无 sm3 预编译，故注册时不做链上"公钥->地址"校验。
 *          该校验由链下 Python 承担：接收方用 gmssl 的 pubkey_to_address() 独立验证
 *          "从本合约拉到的公钥确实派生出该节点地址"，不一致则拒绝。链上仅做：
 *          (a) 白名单 authorized 校验；(b) 公钥长度 64 字节；(c) 每个节点只能注册一次。
 *
 *          【续期为何用 msg.sender 而非链上验签】FISCO 中交易本身由账户私钥签名，
 *          `msg.sender == 某地址` 已等价于"调用者持有该地址私钥"。
 */
contract KeyRegistry {

    // ==================== 有效期 ====================
    // ★★★ 公钥有效期：30 天 ★★★
    // 节点到期后调用 renewKey() 续期（顺延 30 天）。如需调整，改下面这一处即可。
    uint256 public constant VALIDITY_PERIOD = 30 days;

    // ==================== 公钥记录（扁平 mapping，便于 0.4 访问）====================
    mapping(address => bytes)   public publicKeys;      // 节点地址 -> SM2 公钥 64 字节（X||Y，不含 04 前缀）
    mapping(address => uint256) public registeredAt;    // 首次注册时间
    mapping(address => uint256) public lastRenewedAt;   // 最后续期时间
    mapping(address => uint256) public validUntil;      // 有效期截止时间
    mapping(address => bool)    public revoked;         // 是否已吊销

    // 允许查询/注册/续期的节点集合（联盟链内 5 个节点）
    mapping(address => bool) public authorized;

    // ==================== 事件 ====================
    event KeyRegistered(address indexed node, bytes publicKey, uint256 validUntil);
    event KeyRenewed(address indexed node, uint256 validUntil);
    event KeyRevoked(address indexed node);

    modifier onlyAuthorized() {
        require(authorized[msg.sender], "caller not authorized");
        _;
    }

    /// @param center 中心节点地址
    /// @param edge1 边缘1（鲁北风电）
    /// @param edge2 边缘2（胶东光伏）
    /// @param edge3 边缘3（工业负荷）
    /// @param edge4 边缘4（共享储能）
    constructor(address center, address edge1, address edge2, address edge3, address edge4) public {
        _authorize(center);
        _authorize(edge1);
        _authorize(edge2);
        _authorize(edge3);
        _authorize(edge4);
    }

    function _authorize(address a) internal {
        require(a != address(0), "zero address");
        authorized[a] = true;
    }

    // ==================== 注册 ====================
    /// @param publicKey 本节点 SM2 公钥 64 字节（X||Y，不含 04 前缀）
    function registerKey(bytes memory publicKey) public onlyAuthorized {
        require(publicKey.length == 64, "public key must be 64 bytes");
        require(publicKeys[msg.sender].length == 0, "already registered");

        publicKeys[msg.sender]   = publicKey;
        registeredAt[msg.sender] = block.timestamp;
        lastRenewedAt[msg.sender] = block.timestamp;
        validUntil[msg.sender]   = block.timestamp + VALIDITY_PERIOD;
        revoked[msg.sender]      = false;

        emit KeyRegistered(msg.sender, publicKey, block.timestamp + VALIDITY_PERIOD);
    }

    // ==================== 续期 ====================
    /// 到期后调用，validUntil 顺延 VALIDITY_PERIOD。
    /// 交易已由本账户私钥签名，msg.sender 校验即证明私钥仍由本人持有。
    function renewKey() public onlyAuthorized {
        require(publicKeys[msg.sender].length == 64, "no key registered");
        require(!revoked[msg.sender], "key revoked");

        lastRenewedAt[msg.sender] = block.timestamp;
        validUntil[msg.sender]    = block.timestamp + VALIDITY_PERIOD;

        emit KeyRenewed(msg.sender, validUntil[msg.sender]);
    }

    // ==================== 吊销 ====================
    function revokeKey() public onlyAuthorized {
        require(publicKeys[msg.sender].length == 64, "no key registered");
        revoked[msg.sender] = true;
        emit KeyRevoked(msg.sender);
    }

    // ==================== 查询 ====================
    /// @param node 目标节点地址
    function getKey(address node) public view onlyAuthorized returns (
        bytes memory pubKey,
        uint256 regAt,
        uint256 renewAt,
        uint256 until,
        bool isRevoked
    ) {
        require(publicKeys[node].length == 64, "no key registered");
        pubKey    = publicKeys[node];
        regAt     = registeredAt[node];
        renewAt   = lastRenewedAt[node];
        until     = validUntil[node];
        isRevoked = revoked[node];
    }

    /// 某节点公钥当前是否有效（已注册 && 未吊销 && 未过期）
    function isValid(address node) public view onlyAuthorized returns (bool) {
        return publicKeys[node].length == 64 && !revoked[node] && validUntil[node] >= block.timestamp;
    }
}
