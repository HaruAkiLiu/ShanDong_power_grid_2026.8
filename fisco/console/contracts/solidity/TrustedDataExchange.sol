// SPDX-License-Identifier: MIT
pragma solidity >=0.4.24 <0.6.11;

/**
 * @title  可信信息处理存证合约（"可用不可知"）
 * @notice 面向 FISCO BCOS 2.11.0 联盟链（国密模式），5 个预注册节点（4 边缘 + 1 中心）。
 *
 * @dev    本合约只负责三件事，其余一律不做：
 *          1) 状态机   —— 约束一次请求只能按 Initiated -> Forwarded -> CipherSubmitted -> Completed 推进；
 *          2) 权限控制 —— 每个函数限定唯一调用者，故障按"步骤归属"追责；
 *          3) 日志存证 —— 每步发一条 event 上链（即"日志上链"），并锚定 SM3 摘要。
 *
 *          【重要边界】密文、agent 处理过程、处理结果 全部在链下安全信道传输，不上链。
 *          链上只存日志 + SM3 哈希（bytes32）做防篡改锚定。密码学（SM2/SM3/SM4）均在链下完成，
 *          合约不执行任何国密运算。
 *
 *          关联关系：四条日志以 requestId 为逻辑关联键；链下日志库可进一步用交易哈希(txHash)
 *          构造 prevHash 哈希链。
 */
contract TrustedDataExchange {

    // ==================== 角色 ====================
    enum Role { None, Edge, Center }

    // ==================== 请求状态机 ====================
    // 主流程：Initiated(1) -> Forwarded(2) -> CipherSubmitted(3) -> Completed(4)
    // 异常终态：Rejected(边缘拒绝) / Expired(超时) / Canceled(请求方取消)
    enum Status {
        None,            // 0 不存在
        Initiated,       // 1 步骤1：请求方已发起信息请求
        Forwarded,       // 2 步骤2：中心已转发请求
        CipherSubmitted, // 3 步骤3：所有被提名边缘均已提交密文摘要
        Completed,       // 4 步骤4：中心已完成处理并返回结果摘要
        Rejected,        // 5 边缘拒绝供密文
        Expired,         // 6 转发后超时未完成
        Canceled         // 7 请求方取消（兜底）
    }

    // ==================== 请求结构体 ====================
    struct Request {
        bytes32   requestId;      // 主键：请求方链下生成 SM3(请求方地址 ‖ nonce ‖ 时间戳)
        address   requester;      // 步骤1 发起请求的边缘节点
        address[] targetEdges;    // 步骤1 请求中提及的目标边缘节点（可多个）
        bytes32   reqContentHash; // 步骤1 请求内容的 SM3 摘要
        bytes32   resultHash;     // 步骤4 agent 处理结果的 SM3 摘要
        Status    status;         // 当前状态
        uint256   reqTime;        // 步骤1 时间戳
        uint256   fwdTime;        // 步骤2 时间戳
        uint256   resTime;        // 步骤4 时间戳
    }

    // ==================== 存储 ====================
    address public center;                        // 中心节点（云端）地址
    mapping(address => Role) public roles;        // 节点地址 -> 角色
    mapping(address => bool) public registered;   // 节点地址 -> 是否已注册

    mapping(bytes32 => Request) private requests;                        // requestId -> 请求
    mapping(bytes32 => mapping(address => bytes32)) private ciphertextHashes; // requestId -> 边缘 -> 密文SM3
    mapping(bytes32 => uint256) private submitCounts;                    // requestId -> 已提交密文的边缘数

    uint256 public requestCount;                  // 已发起请求总数（统计用）

    // ==================== 超时阈值 ====================
    // ★★★ 超时阈值：8 分钟（480 秒）★★★
    // 用途：中心节点在转发（步骤2）后，若被提名边缘节点超过此时长仍未提交密文（步骤3），
    //       中心可调用 expireRequest() 将请求置为 Expired。
    // 调整：如需修改，仅需改动下面这一处常量。当前 8 minutes = 480 秒。
    uint256 public constant EXPIRY_WINDOW = 8 minutes;

    // ==================== 事件（每步一条日志上链）====================
    // 步骤1 日志
    event RequestCreated(
        bytes32 indexed requestId,
        address indexed requester,
        address[] targetEdges,
        bytes32 reqContentHash,
        uint256 timestamp
    );

    // 步骤2 日志（targetEdges.length 即"转发了几次"）
    event RequestForwarded(
        bytes32 indexed requestId,
        address indexed center,
        address[] targetEdges,
        uint256 timestamp
    );

    // 步骤3 日志（每个边缘各一条）
    event CiphertextSubmitted(
        bytes32 indexed requestId,
        address indexed edge,
        bytes32 ciphertextHash,
        uint256 timestamp
    );

    // 步骤4 日志
    event RequestCompleted(
        bytes32 indexed requestId,
        address indexed center,
        bytes32 resultHash,
        uint256 timestamp
    );

    // 异常日志
    event RequestRejected(
        bytes32 indexed requestId,
        address indexed edge,
        string reason,
        uint256 timestamp
    );
    event RequestExpired(
        bytes32 indexed requestId,
        address indexed center,
        uint256 timestamp
    );
    event RequestCanceled(
        bytes32 indexed requestId,
        address indexed requester,
        uint256 timestamp
    );

    // ==================== 权限修饰器 ====================
    modifier onlyCenter() {
        require(msg.sender == center, "caller is not center node");
        _;
    }

    modifier onlyEdge() {
        require(roles[msg.sender] == Role.Edge, "caller is not an edge node");
        _;
    }

    modifier onlyRegistered() {
        require(registered[msg.sender], "caller not registered");
        _;
    }

    // ==================== 构造函数 ====================
    /// @param _center 中心节点（云端）链上地址
    /// @param _edge1  边缘1（鲁北风电）
    /// @param _edge2  边缘2（胶东光伏）
    /// @param _edge3  边缘3（工业负荷）
    /// @param _edge4  边缘4（共享储能）
    constructor(address _center, address _edge1, address _edge2, address _edge3, address _edge4) public {
        require(_center != address(0), "invalid center address");
        center = _center;
        registered[_center] = true;
        roles[_center] = Role.Center;

        _registerEdge(_edge1);
        _registerEdge(_edge2);
        _registerEdge(_edge3);
        _registerEdge(_edge4);
    }

    function _registerEdge(address e) internal {
        require(e != address(0), "invalid edge address");
        registered[e] = true;
        roles[e] = Role.Edge;
    }

    // ==================== 步骤1：请求方发起信息请求 ====================
    /// @param requestId      链下生成的请求唯一标识
    /// @param reqContentHash 请求内容的 SM3 摘要（链下算好）
    /// @param targetEdges    请求中提及的目标边缘节点
    function requestInfo(
        bytes32 requestId,
        bytes32 reqContentHash,
        address[] memory targetEdges
    ) public onlyEdge {
        require(requestId != bytes32(0), "empty requestId");
        require(requests[requestId].requester == address(0), "requestId already exists");
        require(targetEdges.length > 0, "no target edges");

        for (uint256 i = 0; i < targetEdges.length; i++) {
            require(roles[targetEdges[i]] == Role.Edge, "target is not an edge");
            for (uint256 j = 0; j < i; j++) {
                require(targetEdges[j] != targetEdges[i], "duplicate target edge");
            }
        }

        Request storage req = requests[requestId];
        req.requestId      = requestId;
        req.requester      = msg.sender;
        req.targetEdges    = targetEdges;
        req.reqContentHash = reqContentHash;
        req.status         = Status.Initiated;
        req.reqTime        = block.timestamp;

        requestCount++;

        emit RequestCreated(requestId, msg.sender, targetEdges, reqContentHash, block.timestamp);
    }

    // ==================== 步骤2：中心转发请求 ====================
    /// @param requestId 待转发的请求标识（转发目标已由步骤1确定，中心据实转发）
    function forwardRequest(bytes32 requestId) public onlyCenter {
        Request storage req = requests[requestId];
        require(req.status == Status.Initiated, "request not in Initiated state");

        req.status  = Status.Forwarded;
        req.fwdTime = block.timestamp;

        emit RequestForwarded(requestId, msg.sender, req.targetEdges, block.timestamp);
    }

    // ==================== 步骤3：被提名边缘提交密文摘要 ====================
    /// @dev 密文本身走链下信道，这里只提交其 SM3 摘要做存证。
    ///      "确认步骤1、2日志无误"由边缘在链下用 SDK 完成（选项B），链上仅做轻校验。
    function submitCiphertext(bytes32 requestId, bytes32 ciphertextHash) public onlyEdge {
        require(ciphertextHash != bytes32(0), "empty ciphertext hash");

        Request storage req = requests[requestId];
        require(req.status == Status.Forwarded, "request not in Forwarded state");
        require(_isTargetEdge(req, msg.sender), "caller is not a target edge");
        require(ciphertextHashes[requestId][msg.sender] == bytes32(0), "already submitted");

        ciphertextHashes[requestId][msg.sender] = ciphertextHash;
        submitCounts[requestId]++;

        emit CiphertextSubmitted(requestId, msg.sender, ciphertextHash, block.timestamp);

        // 所有被提名边缘均已提交密文 -> 状态推进到 CipherSubmitted（步骤3达成）
        if (submitCounts[requestId] == req.targetEdges.length) {
            req.status = Status.CipherSubmitted;
        }
    }

    // ==================== 步骤4：中心完成处理并返回结果摘要 ====================
    /// @param resultHash agent 处理结果的 SM3 摘要（结果本体走链下返回）
    function completeRequest(bytes32 requestId, bytes32 resultHash) public onlyCenter {
        require(resultHash != bytes32(0), "empty result hash");

        Request storage req = requests[requestId];
        require(req.status == Status.CipherSubmitted, "request not in CipherSubmitted state");

        req.resultHash = resultHash;
        req.status     = Status.Completed;
        req.resTime    = block.timestamp;

        emit RequestCompleted(requestId, msg.sender, resultHash, block.timestamp);
    }

    // ==================== 异常路径 ====================

    /// 被提名边缘拒绝供密文（第3步追责对象：该边缘）
    function rejectRequest(bytes32 requestId, string memory reason) public onlyEdge {
        Request storage req = requests[requestId];
        require(req.status == Status.Forwarded, "request not in Forwarded state");
        require(_isTargetEdge(req, msg.sender), "caller is not a target edge");

        req.status = Status.Rejected;

        emit RequestRejected(requestId, msg.sender, reason, block.timestamp);
    }

    /// 中心判定超时（转发后超过 EXPIRY_WINDOW 仍未完成）
    function expireRequest(bytes32 requestId) public onlyCenter {
        Request storage req = requests[requestId];
        require(req.status == Status.Forwarded, "request not in Forwarded state");
        require(block.timestamp >= req.fwdTime + EXPIRY_WINDOW, "not expired yet");

        req.status = Status.Expired;

        emit RequestExpired(requestId, msg.sender, block.timestamp);
    }

    /// 请求方取消自己尚未完成的请求（兜底：中心掉线/恶意时）
    function cancelRequest(bytes32 requestId) public {
        Request storage req = requests[requestId];
        require(req.requester == msg.sender, "caller is not the requester");
        require(_isActive(req.status), "request already in terminal state");

        req.status = Status.Canceled;

        emit RequestCanceled(requestId, msg.sender, block.timestamp);
    }

    // ==================== 查询 ====================
    function getRequest(bytes32 requestId) public view onlyRegistered returns (
        address   requester,
        address[] memory targetEdges,
        bytes32   reqContentHash,
        bytes32   resultHash,
        Status    status,
        uint256   reqTime,
        uint256   fwdTime,
        uint256   resTime
    ) {
        Request storage req = requests[requestId];
        require(req.requester != address(0), "request not found");
        return (
            req.requester,
            req.targetEdges,
            req.reqContentHash,
            req.resultHash,
            req.status,
            req.reqTime,
            req.fwdTime,
            req.resTime
        );
    }

    /// 查询某边缘对某请求提交的密文摘要
    function getCiphertextHash(bytes32 requestId, address edge) public view onlyRegistered returns (bytes32) {
        return ciphertextHashes[requestId][edge];
    }

    /// 查询某请求已提交密文的边缘数
    function getSubmitCount(bytes32 requestId) public view onlyRegistered returns (uint256) {
        return submitCounts[requestId];
    }

    // ==================== 内部辅助 ====================
    function _isTargetEdge(Request storage req, address who) internal view returns (bool) {
        for (uint256 i = 0; i < req.targetEdges.length; i++) {
            if (req.targetEdges[i] == who) {
                return true;
            }
        }
        return false;
    }

    function _isActive(Status s) internal pure returns (bool) {
        return s == Status.Initiated || s == Status.Forwarded || s == Status.CipherSubmitted;
    }
}
