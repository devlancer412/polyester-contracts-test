// SPDX-License-Identifier: MIT
pragma solidity 0.8.22;

import "@openzeppelin/contracts-upgradeable/access/AccessControlUpgradeable.sol";
import "@openzeppelin/contracts-upgradeable/utils/ReentrancyGuardUpgradeable.sol";
import "@openzeppelin/contracts-upgradeable/utils/cryptography/EIP712Upgradeable.sol";
import "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import "@openzeppelin/contracts/token/ERC20/extensions/IERC20Metadata.sol";
import "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import "./interfaces/ITradingGateway.sol";
import "../utils/RepeatCallGuard.sol";
import "../libs/MathLib.sol";
import "../account/interfaces/IFundingAccount.sol";
import "../account/interfaces/IZipperEndpoint.sol";
import "../account/interfaces/IZipperFactoryFee.sol";

contract TradingGateway is ITradingGateway, EIP712Upgradeable, RepeatCallGuard, AccessControlUpgradeable, ReentrancyGuardUpgradeable {
  using SafeERC20 for IERC20;

  // ============ CONSTANTS ============

  /// @dev Role identifier for editors who can configure tokens and pools
  bytes32 public constant EDITOR_ROLE = keccak256("EDITOR_ROLE");

  /// @notice This role is used to approve withdrawals for an account
  bytes32 public constant WITHDRAW_APPROVER_ROLE = keccak256("WITHDRAW_APPROVER_ROLE");

  /// @dev EIP-712 typehash for withdraw operations
  bytes32 public constant WITHDRAW_TYPEHASH =
    keccak256("Withdraw(bytes32 intentHash,address submitter,address account,bytes32 uAssetId,uint256 uAmount,uint256 nonce,uint256 deadline)");

  /// @dev EIP-712 typehash for cross-chain withdraw operations
  bytes32 public constant WITHDRAW_TO_CHAIN_TYPEHASH =
    keccak256(
      "WithdrawToChain(bytes32 intentHash,address submitter,address account,uint16 chainId,address zToken,bytes32 withdrawDestinationHash,uint256 zAmount,uint256 maxFee,uint256 nonce,uint256 deadline)"
    );

  /// @dev Maximum number of signatures allowed per withdrawal to prevent gas exhaustion
  uint256 public constant MAX_SIGNATURES = 10;

  uint256 private constant BITMAP_WORD_SIZE = 256;

  /// @dev Decimal places for uAssets
  uint8 public constant U_DECIMALS = 18;

  // ============ STATE VARIABLES ============

  /// @dev Account nonces for signature replay protection: account address => nonce
  mapping(address => uint256) public nonces;

  /// @dev Mapping to track enabled unified assets: uAsset id => enabled status
  mapping(bytes32 => TokenConfig) private uAssetConfigs;

  /// @notice Reference to the funding account contract
  /// @dev Handles token deposits, withdrawals, and balance freezing
  IFundingAccount public fundingAccount;

  /// @dev Approver weights: approver address => weight
  mapping(address => uint256) public approverWeights;

  /// @dev Number of unique approvers required for a withdrawal
  uint256 public approversRequired;

  /// @dev Total weight required for a withdrawal
  uint256 public weightsRequired;

  /// @dev Total active approver weight
  uint256 public totalApproverWeight;

  /// @dev Whether deposits are paused
  bool public depositPaused;

  /// @dev Whether withdrawals are paused
  bool public withdrawPaused;

  // ============ MODIFIERS ============

  /**
   * @dev Ensures deposit is not paused
   */
  modifier whenDepositNotPaused() {
    if (depositPaused) revert DepositPausedError();
    _;
  }

  /**
   * @dev Ensures withdraw is not paused
   */
  modifier whenWithdrawNotPaused() {
    if (withdrawPaused) revert WithdrawPausedError();
    _;
  }

  /**
   * @dev Ensures the amount is greater than zero
   * @param amount The amount to validate
   */
  modifier validAmount(uint256 amount) {
    if (amount == 0) revert InvalidAmount();
    _;
  }

  // ============ CONSTRUCTOR & INITIALIZATION ============

  /// @custom:oz-upgrades-unsafe-allow constructor
  constructor() {
    _disableInitializers();
  }

  /**
   * @dev Initializes the contract with default roles and security settings
   * @notice This function can only be called once during contract deployment
   */
  function TradingGatewayInit(address fundingAccount_) external initializer {
    __EIP712_init("TradingGateway", "1.0.0");
    __ReentrancyGuard_init();
    __AccessControl_init();

    address sender_ = _msgSender();
    _grantRole(DEFAULT_ADMIN_ROLE, sender_);
    _grantRole(EDITOR_ROLE, sender_);

    if (fundingAccount_ == address(0)) revert ZeroAddress();
    fundingAccount = IFundingAccount(fundingAccount_);
    _allowRepeatCall[address(fundingAccount)] = true;

    // Initialize defaults based on requirement (safe defaults, should be configured after)
    approversRequired = 1;
    weightsRequired = 1;
  }

  // ============ VIEW FUNCTIONS ============

  /// @dev uAsset configuration mapping: uAsset id => TokenConfig
  function getUAssetConfig(bytes32 uAssetId) external view returns (TokenConfig memory) {
    return uAssetConfigs[uAssetId];
  }

  /// @dev Pool balances: uAsset id => balance amount
  function appUBalances(bytes32 uAssetId) external view returns (uint256) {
    return fundingAccount.appUBalances(address(this), address(this), uAssetId);
  }

  // ============ PUBLIC FUNCTIONS ============

  /**
   * @dev Deposits Unified Assets into the exchange and credits the caller account
   * @param uAssetId The id of the unified asset to deposit
   * @param uAmount The amount of the unified asset to deposit
   * Emits a {Deposit} event
   */
  function deposit(bytes32 uAssetId, uint256 uAmount) external validAmount(uAmount) nonReentrant whenDepositNotPaused {
    _deposit(msg.sender, msg.sender, uAssetId, uAmount, true);
  }

  /**
   * @dev Deposits Unified Assets into the exchange on behalf of a bridge request.
   *      Can only be called by the FundingAccount.
   * @param requestId The Zipper request ID that triggered the deposit
   * @param account The account to credit
   * @param uAssetId The id of the unified asset to deposit
   * @param uAmount The amount of the unified asset to deposit
   */
  function depositForRequest(
    uint256 requestId,
    address account,
    bytes32 uAssetId,
    uint256 uAmount
  ) external override validAmount(uAmount) nonReentrant whenDepositNotPaused returns (address finalRouteReceiver) {
    if (msg.sender != address(fundingAccount)) revert Unauthorized();
    _deposit(account, account, uAssetId, uAmount, false);
    emit BridgeDepositCredited(requestId, account, account, uAssetId, uAmount);
    return address(this);
  }

  /**
   * @dev Deposits Unified Assets into the exchange on behalf of another account.
   *      The caller pays from their available balance.
   * @param toAccount The account to credit
   * @param uAssetId The id of the unified asset to deposit
   * @param uAmount The amount of the unified asset to deposit
   * Emits a {Deposit} event with `toAccount` as the credited account.
   */
  function depositTo(address toAccount, bytes32 uAssetId, uint256 uAmount) external override validAmount(uAmount) nonReentrant whenDepositNotPaused {
    if (toAccount == address(0)) revert ZeroAddress();
    fundingAccount.validateInternalAccountAllowlist(msg.sender, toAccount);
    _deposit(msg.sender, toAccount, uAssetId, uAmount, true);
  }

  function _deposit(address fromAccount, address toAccount, bytes32 uAssetId, uint256 uAmount, bool emitEvent) internal {
    if (fromAccount == address(0)) revert ZeroAddress();
    if (toAccount == address(0)) revert ZeroAddress();
    if (uAssetId == bytes32(0)) revert ZeroId();
    if (!uAssetConfigs[uAssetId].deposit) revert UAssetDisabled();

    if (fundingAccount.accountUBalances(fromAccount, uAssetId) < uAmount) revert UserUInsufficientBalance();
    fundingAccount.appFreeze(fromAccount, address(this), uAssetId, uAmount);

    if (emitEvent) {
      emit Deposit(fromAccount, toAccount, uAssetId, uAmount);
    }
  }

  /**
   * @dev Withdraws Unified Assets from TradingGateway and sends them to the account's FundingAccount balance
   * @notice This function requires backend supervision via EIP-712 signatures (WITHDRAW_APPROVER_ROLE).
   *         It unlocks funds from the app balance to the account's available FundingAccount balance.
   * @param intentHash Off-chain intent identifier included in the signed payload
   * @param uAssetId The id of the unified asset to withdraw
   * @param uAmount The amount of the unified asset to withdraw
   * @param account The account for whom the withdrawal is being made
   * @param deadline The signature expiration timestamp
   * @param signatures The EIP-712 signatures authorizing the withdrawal
   *
   * Requirements:
   * - Token must be configured for withdrawals
   * - Account must have sufficient balance
   * - Signatures must be valid and not expired
   * - Nonce must be current to prevent replay attacks
   * - Must meet multi-sig approver and weight requirements
   *
   * Emits a {WithdrawToFundingRequestCreated} event
   */
  function withdraw(
    bytes32 intentHash,
    address account,
    bytes32 uAssetId,
    uint256 uAmount,
    uint256 deadline,
    bytes[] calldata signatures
  ) external validAmount(uAmount) nonReentrant whenWithdrawNotPaused {
    _withdraw(msg.sender, intentHash, account, uAssetId, uAmount, deadline, signatures);
  }

  function _withdraw(
    address submitter,
    bytes32 intentHash,
    address account,
    bytes32 uAssetId,
    uint256 uAmount,
    uint256 deadline,
    bytes[] calldata signatures
  ) private {
    if (uAmount == 0) revert InvalidAmount();
    if (uAssetId == bytes32(0)) revert ZeroId();
    if (account == address(0)) revert ZeroAddress();
    if (!uAssetConfigs[uAssetId].withdraw) revert UAssetDisabled();
    if (signatures.length > MAX_SIGNATURES) revert InvalidSignature();

    // Get current nonce for account
    uint256 currentNonce = nonces[account];

    // Validate deadline is not expired
    if (block.timestamp > deadline) revert SignatureExpired();
    // Validate deadline is not too far in the future. Bc the challenge window is 30 minutes, keeping signatures under 15 minutes ensures they're used within the current state period
    if (deadline > block.timestamp + 15 minutes) revert InvalidDeadline();

    // Validate the signatures
    _validateWithdrawToFundingSignature(intentHash, submitter, account, uAssetId, uAmount, currentNonce, deadline, signatures);

    // Increment nonce to prevent replay attacks
    nonces[account] = currentNonce + 1;

    // Update balances.
    fundingAccount.appUnfreeze(address(this), account, uAssetId, uAmount);

    emit WithdrawToFundingRequestCreated(intentHash, account, uAssetId, uAmount, deadline, currentNonce);
  }

  /**
   * @dev Withdraws zTokens directly to a destination chain using signature verification.
   * @notice This function requires backend supervision via EIP-712 signatures (WITHDRAW_APPROVER_ROLE).
   *         It unlocks the funds from the pool and executes a cross-chain withdrawal.
   *         Amount model:
   *         - request.zAmount is the gross amount in zToken units.
   *         - feeZ is fetched on-chain from the fee factory.
   *         - the destination-chain withdraw amount is request.zAmount - feeZ.
   *         - total debited from TradingGateway frozen balance is request.zAmount normalized to uAsset decimals.
   * @param intentHash Off-chain intent identifier included in the signed payload
   * @param account The account for whom the withdrawal is being made
   * @param request The withdrawal request with gross amount (zAmount) and fee cap (maxFee)
   * @param deadline The signature expiration timestamp
   * @param gatewaySignatures The EIP-712 signatures authorizing the withdrawal
   */
  function withdrawToChain(
    bytes32 intentHash,
    address account,
    IZipperEndpoint.WithdrawRequest calldata request,
    uint256 deadline,
    bytes[] calldata gatewaySignatures
  ) external nonReentrant whenWithdrawNotPaused {
    _withdrawToChain(msg.sender, intentHash, account, request, deadline, gatewaySignatures);
  }

  function _withdrawToChain(
    address submitter,
    bytes32 intentHash,
    address account,
    IZipperEndpoint.WithdrawRequest calldata request,
    uint256 deadline,
    bytes[] calldata gatewaySignatures
  ) private {
    if (account == address(0)) revert ZeroAddress();
    if (gatewaySignatures.length > MAX_SIGNATURES) revert InvalidSignature();

    uint256 currentNonce = nonces[account];

    if (block.timestamp > deadline) revert SignatureExpired();
    if (deadline > block.timestamp + 15 minutes) revert InvalidDeadline();

    bytes32 uAssetId = fundingAccount.zTokenToUAsset(request.zToken);
    if (uAssetId == bytes32(0)) revert ZeroId();
    if (!uAssetConfigs[uAssetId].withdraw) revert UAssetDisabled();

    address feeFactoryAddr = IZipperEndpoint(fundingAccount.zipperEndpoint()).feeFactory();
    if (feeFactoryAddr == address(0)) revert ZeroAddress();
    uint256 feeZ = IZipperFactoryFee(feeFactoryAddr).getFee(request.chainId, request.zToken);
    if (feeZ > request.maxFee) revert FeeExceedsMax();

    (uint256 withdrawUAmount, uint256 totalUAmount) = _resolveWithdrawToChainUAmounts(request.zToken, request.zAmount, feeZ);
    _validateWithdrawToChainSignature(intentHash, submitter, account, request, currentNonce, deadline, gatewaySignatures);

    nonces[account] = currentNonce + 1;

    _finalizeWithdrawToChain(intentHash, account, uAssetId, currentNonce, request, deadline, feeZ, withdrawUAmount, totalUAmount);
  }

  function withdrawBatch(WithdrawBatchItem[] calldata withdrawals, bool requireSuccess) external nonReentrant whenWithdrawNotPaused {
    uint256 requestsCount = withdrawals.length;
    uint256 successCount;
    uint256[] memory successBitmap;

    if (!requireSuccess) {
      successBitmap = new uint256[]((requestsCount + BITMAP_WORD_SIZE - 1) / BITMAP_WORD_SIZE);
    }

    for (uint256 i = 0; i < requestsCount; ) {
      WithdrawBatchItem calldata withdrawal = withdrawals[i];

      if (requireSuccess) {
        _withdraw(
          msg.sender,
          withdrawal.intentHash,
          withdrawal.account,
          withdrawal.uAssetId,
          withdrawal.uAmount,
          withdrawal.deadline,
          withdrawal.signatures
        );
      } else {
        (bool success, bytes memory revertData) = address(this).call(abi.encodeCall(this.withdrawBatchItem, (msg.sender, withdrawal)));
        if (!success && revertData.length == 0) revert BatchItemFailedWithoutReason(i);
        if (success) {
          unchecked {
            ++successCount;
          }
          successBitmap[i / BITMAP_WORD_SIZE] |= uint256(1) << (i % BITMAP_WORD_SIZE);
        }
      }

      unchecked {
        ++i;
      }
    }

    if (requireSuccess) {
      successCount = requestsCount;
    }

    emit WithdrawBatchProcessed(msg.sender, requireSuccess, requestsCount, successCount, successBitmap);
  }

  function withdrawBatchItem(address submitter, WithdrawBatchItem calldata withdrawal) external {
    if (msg.sender != address(this)) revert Unauthorized();
    _withdraw(
      submitter,
      withdrawal.intentHash,
      withdrawal.account,
      withdrawal.uAssetId,
      withdrawal.uAmount,
      withdrawal.deadline,
      withdrawal.signatures
    );
  }

  function withdrawToChainBatch(WithdrawToChainBatchItem[] calldata withdrawals, bool requireSuccess) external nonReentrant whenWithdrawNotPaused {
    uint256 requestsCount = withdrawals.length;
    uint256 successCount;
    uint256[] memory successBitmap;

    if (!requireSuccess) {
      successBitmap = new uint256[]((requestsCount + BITMAP_WORD_SIZE - 1) / BITMAP_WORD_SIZE);
    }

    for (uint256 i = 0; i < requestsCount; ) {
      WithdrawToChainBatchItem calldata withdrawal = withdrawals[i];

      if (requireSuccess) {
        _withdrawToChain(
          msg.sender,
          withdrawal.intentHash,
          withdrawal.account,
          withdrawal.request,
          withdrawal.deadline,
          withdrawal.gatewaySignatures
        );
      } else {
        (bool success, bytes memory revertData) = address(this).call(abi.encodeCall(this.withdrawToChainBatchItem, (msg.sender, withdrawal)));
        if (!success && revertData.length == 0) revert BatchItemFailedWithoutReason(i);
        if (success) {
          unchecked {
            ++successCount;
          }
          successBitmap[i / BITMAP_WORD_SIZE] |= uint256(1) << (i % BITMAP_WORD_SIZE);
        }
      }

      unchecked {
        ++i;
      }
    }

    if (requireSuccess) {
      successCount = requestsCount;
    }

    emit WithdrawToChainBatchProcessed(msg.sender, requireSuccess, requestsCount, successCount, successBitmap);
  }

  function withdrawToChainBatchItem(address submitter, WithdrawToChainBatchItem calldata withdrawal) external {
    if (msg.sender != address(this)) revert Unauthorized();
    _withdrawToChain(submitter, withdrawal.intentHash, withdrawal.account, withdrawal.request, withdrawal.deadline, withdrawal.gatewaySignatures);
  }

  function _finalizeWithdrawToChain(
    bytes32 intentHash,
    address account,
    bytes32 uAssetId,
    uint256 currentNonce,
    IZipperEndpoint.WithdrawRequest calldata request,
    uint256 deadline,
    uint256 feeZ,
    uint256 withdrawUAmount,
    uint256 totalUAmount
  ) private {
    fundingAccount.appUnfreeze(address(this), account, uAssetId, totalUAmount);

    uint256 requestId = fundingAccount.appWithdrawToChain(account, request);

    emit WithdrawToChainRequestCreated(
      intentHash,
      requestId,
      account,
      uAssetId,
      withdrawUAmount,
      feeZ,
      currentNonce,
      request.chainId,
      request.withdrawDestination,
      deadline
    );
  }

  // ============ EDITOR FUNCTIONS ============

  /**
   * @dev Configures deposit and withdrawal permissions for a unified asset
   * @param uAssetId The id of the unified asset to configure
   * @param enabled Whether the unified asset should be enabled
   * @param depositAllowed Whether deposits should be allowed for this asset
   * @param withdrawAllowed Whether withdrawals should be allowed for this asset
   *
   * Requirements:
   * - Caller must have EDITOR_ROLE
   *
   * Emits a {UAssetConfigSet} event
   */
  function configUAsset(bytes32 uAssetId, bool enabled, bool depositAllowed, bool withdrawAllowed) external onlyRole(EDITOR_ROLE) {
    if (enabled && !fundingAccount.getUAssetConfig(uAssetId).enabled) revert UAssetDisabled();

    uAssetConfigs[uAssetId] = TokenConfig(enabled, depositAllowed, withdrawAllowed);

    emit UAssetConfigSet(uAssetId, enabled, depositAllowed, withdrawAllowed);
  }

  /**
   * @dev Add an approver
   * @param approver Approver address
   * @param weight Approver weight
   */
  function addApprover(address approver, uint256 weight) external onlyRole(EDITOR_ROLE) {
    if (approver == address(0)) revert ZeroAddress();
    if (weight == 0) revert InvalidWeight();
    if (hasRole(WITHDRAW_APPROVER_ROLE, approver)) revert ApproverAlreadyExists();

    _grantRole(WITHDRAW_APPROVER_ROLE, approver);
    approverWeights[approver] = weight;
    totalApproverWeight += weight;

    emit ApproverAdded(approver, weight);
  }

  /**
   * @dev Remove an approver
   * @param approver Approver address
   */
  function removeApprover(address approver) external onlyRole(EDITOR_ROLE) {
    if (!hasRole(WITHDRAW_APPROVER_ROLE, approver)) revert ApproverDoesNotExist();

    uint256 weight = approverWeights[approver];
    _revokeRole(WITHDRAW_APPROVER_ROLE, approver);
    delete approverWeights[approver];
    totalApproverWeight -= weight;

    emit ApproverRemoved(approver);
  }

  /**
   * @dev Set multi-sig requirements
   * @param _approversRequired Number of approvers required
   * @param _weightsRequired Total weight required
   */
  function setMultiSigRequirements(uint256 _approversRequired, uint256 _weightsRequired) external onlyRole(EDITOR_ROLE) {
    if (_approversRequired == 0) revert InvalidAmount();
    if (_approversRequired > MAX_SIGNATURES) revert InvalidApprover();
    if (_weightsRequired == 0) revert InvalidWeight();

    approversRequired = _approversRequired;
    weightsRequired = _weightsRequired;

    emit MultiSigRequirementsSet(_approversRequired, _weightsRequired);
  }

  /**
   * @dev Sets the deposit pause state
   * @param paused Whether to pause deposits
   */
  function setDepositPause(bool paused) external onlyRole(EDITOR_ROLE) {
    depositPaused = paused;
    emit DepositPausedUpdated(msg.sender, depositPaused);
  }

  /**
   * @dev Sets the withdraw pause state
   * @param paused Whether to pause withdrawals
   */
  function setWithdrawPause(bool paused) external onlyRole(EDITOR_ROLE) {
    withdrawPaused = paused;
    emit WithdrawPausedUpdated(msg.sender, withdrawPaused);
  }

  // ============ ACCESS CONTROL OVERRIDES ============

  /**
   * @dev Overrides grantRole to prevent manual assignment of WITHDRAW_APPROVER_ROLE
   * @notice Use addApprover instead
   */
  function grantRole(bytes32 role, address account) public override {
    if (role == WITHDRAW_APPROVER_ROLE) revert("Use addApprover");
    super.grantRole(role, account);
  }

  /**
   * @dev Overrides revokeRole to prevent manual revocation of WITHDRAW_APPROVER_ROLE
   * @notice Use removeApprover instead
   */
  function revokeRole(bytes32 role, address account) public override {
    if (role == WITHDRAW_APPROVER_ROLE) revert("Use removeApprover");
    super.revokeRole(role, account);
  }

  /**
   * @dev Overrides renounceRole to prevent manual renunciation of WITHDRAW_APPROVER_ROLE
   * @notice Use removeApprover instead (requires admin)
   */
  function renounceRole(bytes32 role, address account) public override {
    if (role == WITHDRAW_APPROVER_ROLE) revert("Use removeApprover");
    super.renounceRole(role, account);
  }

  // ============ PRIVATE FUNCTIONS ============

  function _resolveWithdrawToChainUAmounts(
    address zToken,
    uint256 zAmount,
    uint256 feeZ
  ) internal view returns (uint256 withdrawUAmount, uint256 totalUAmount) {
    if (zAmount <= feeZ) revert InvalidAmount();

    uint8 zDecimals = IERC20Metadata(zToken).decimals();
    (withdrawUAmount, ) = MathLib.convertDecimals(zAmount - feeZ, zDecimals, U_DECIMALS);
    if (withdrawUAmount == 0) revert InvalidAmount();

    (totalUAmount, ) = MathLib.convertDecimals(zAmount, zDecimals, U_DECIMALS);
  }

  /**
   * @dev Validates EIP-712 signatures against a digest
   * @param digest The digest to validate
   * @param signatures The signatures to validate
   */
  function _validateMultiSignatureDigest(bytes32 digest, bytes[] calldata signatures) internal view {
    uint256 approverCount = 0;
    uint256 weightSum = 0;

    // Used to check for duplicates without enforcing sort order
    // Since the number of signatures is small (capped at MAX_SIGNATURES), this is gas efficient
    address[] memory seenApprovers = new address[](signatures.length);

    for (uint256 i = 0; i < signatures.length; i++) {
      address signer = ECDSA.recover(digest, signatures[i]);

      // Check if signer has WITHDRAW_APPROVER_ROLE
      if (!hasRole(WITHDRAW_APPROVER_ROLE, signer)) revert InvalidRole();

      // Check for duplicates
      for (uint256 j = 0; j < i; j++) {
        if (seenApprovers[j] == signer) revert DuplicateApprover();
      }
      seenApprovers[i] = signer;

      approverCount++;
      weightSum += approverWeights[signer];
    }

    if (approverCount < approversRequired) revert InsufficientApprovers();
    if (weightSum < weightsRequired) revert InsufficientWeight();
  }

  /**
   * @dev Validates EIP-712 signatures for withdraw operations
   * @param intentHash Off-chain intent identifier included in the signed payload
   * @param account The account for whom the withdrawal is being made
   * @param uAssetId The id of the unified asset to withdraw
   * @param uAmount The amount of the unified asset to withdraw
   * @param nonce The current nonce for the account
   * @param deadline The signature expiration timestamp
   * @param signatures The EIP-712 signatures to validate
   */
  function _validateWithdrawToFundingSignature(
    bytes32 intentHash,
    address submitter,
    address account,
    bytes32 uAssetId,
    uint256 uAmount,
    uint256 nonce,
    uint256 deadline,
    bytes[] calldata signatures
  ) internal view {
    bytes32 structHash = keccak256(abi.encode(WITHDRAW_TYPEHASH, intentHash, submitter, account, uAssetId, uAmount, nonce, deadline));
    bytes32 digest = _hashTypedDataV4(structHash);
    _validateMultiSignatureDigest(digest, signatures);
  }

  /**
   * @dev Validates EIP-712 signatures for cross-chain withdraw operations
   * @param submitter The caller that submits the withdrawal
   * @param intentHash Off-chain intent identifier included in the signed payload
   * @param account The account for whom the withdrawal is being made
   * @param request The cross-chain withdrawal request
   * @param nonce The current nonce for the account
   * @param deadline The signature expiration timestamp
   * @param signatures The EIP-712 signatures to validate
   */
  function _validateWithdrawToChainSignature(
    bytes32 intentHash,
    address submitter,
    address account,
    IZipperEndpoint.WithdrawRequest calldata request,
    uint256 nonce,
    uint256 deadline,
    bytes[] calldata signatures
  ) internal view {
    bytes32 structHash = keccak256(
      abi.encode(
        WITHDRAW_TO_CHAIN_TYPEHASH,
        intentHash,
        submitter,
        account,
        request.chainId,
        request.zToken,
        keccak256(request.withdrawDestination),
        request.zAmount,
        request.maxFee,
        nonce,
        deadline
      )
    );
    bytes32 digest = _hashTypedDataV4(structHash);
    _validateMultiSignatureDigest(digest, signatures);
  }
}
