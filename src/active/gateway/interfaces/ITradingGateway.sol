// SPDX-License-Identifier: MIT
pragma solidity 0.8.22;

import "../../account/interfaces/IUAssetReceiver.sol";
import { IZipperEndpoint } from "../../account/interfaces/IZipperEndpoint.sol";

interface ITradingGateway is IUAssetReceiver {
  // ============ STRUCTS ============

  /**
   * @dev Configuration structure for token permissions
   * @param enabled Whether the token is enabled
   * @param deposit Whether deposits are allowed for this token
   * @param withdraw Whether withdrawals are allowed for this token
   */
  struct TokenConfig {
    bool enabled;
    bool deposit;
    bool withdraw;
  }

  struct WithdrawBatchItem {
    bytes32 intentHash;
    address account;
    bytes32 uAssetId;
    uint256 uAmount;
    uint256 deadline;
    bytes[] signatures;
  }

  struct WithdrawToChainBatchItem {
    bytes32 intentHash;
    address account;
    IZipperEndpoint.WithdrawRequest request;
    uint256 deadline;
    bytes[] gatewaySignatures;
  }

  // ============ EVENTS ============

  /// @dev Emitted when an account deposits Unified Assets into TradingGateway
  event Deposit(address indexed fromAccount, address indexed toAccount, bytes32 indexed uAssetId, uint256 uAmount);

  /// @dev Emitted when a bridge request deposits unified assets into TradingGateway
  event BridgeDepositCredited(uint256 indexed requestId, address indexed fromAccount, address indexed toAccount, bytes32 uAssetId, uint256 uAmount);

  /// @dev Emitted when an account withdraw-to-funding request is created
  event WithdrawToFundingRequestCreated(
    bytes32 indexed intentHash,
    address indexed account,
    bytes32 indexed uAssetId,
    uint256 uAmount,
    uint256 deadline,
    uint256 nonce
  );

  /// @dev Emitted when an account withdraws directly to a destination chain
  /// @param feeZAmount Bridge fee charged in Zipped Amount units from the on-chain fee oracle
  event WithdrawToChainRequestCreated(
    bytes32 indexed intentHash,
    uint256 indexed requestId,
    address indexed account,
    bytes32 uAssetId,
    uint256 uAmount,
    uint256 feeZAmount,
    uint256 nonce,
    uint16 chainId,
    bytes withdrawDestination,
    uint256 deadline
  );

  event WithdrawBatchProcessed(address indexed caller, bool requireSuccess, uint256 requestsCount, uint256 successCount, uint256[] successBitmap);

  event WithdrawToChainBatchProcessed(
    address indexed caller,
    bool requireSuccess,
    uint256 requestsCount,
    uint256 successCount,
    uint256[] successBitmap
  );

  /// @dev Emitted when unified asset configuration is updated
  event UAssetConfigSet(bytes32 indexed uAssetId, bool enabled, bool deposit, bool withdraw);

  /// @dev Emitted when an approver is added
  event ApproverAdded(address indexed approver, uint256 weight);

  /// @dev Emitted when an approver is removed
  event ApproverRemoved(address indexed approver);

  /// @dev Emitted when multi-sig requirements are updated
  event MultiSigRequirementsSet(uint256 approversRequired, uint256 weightsRequired);

  /// @dev Emitted when deposit is paused updated
  event DepositPausedUpdated(address account, bool paused);

  /// @dev Emitted when withdraw is paused updated
  event WithdrawPausedUpdated(address account, bool paused);

  // ============ ERRORS ============

  /// @dev Thrown when amount is zero or invalid
  error InvalidAmount();

  /// @dev Thrown when uAssetId is zero
  error ZeroId();

  /// @dev Thrown when address is zero
  error ZeroAddress();

  /// @dev Thrown when unified asset is disabled for the operation
  error UAssetDisabled();

  /// @dev Thrown when user has insufficient unified asset balance
  error UserUInsufficientBalance();

  /// @dev Thrown when signature has expired
  error SignatureExpired();

  /// @dev Thrown when deadline is invalid (too far in future)
  error InvalidDeadline();

  /// @dev Thrown when caller doesn't have required role
  error InvalidRole();

  /// @dev Thrown when approver setup is invalid
  error InvalidApprover();

  /// @dev Thrown when weight is invalid
  error InvalidWeight();

  /// @dev Thrown when duplicate approver signature is found
  error DuplicateApprover();

  /// @dev Thrown when signature verification fails
  error InvalidSignature();

  /// @dev Thrown when insufficient approvers for operation
  error InsufficientApprovers();

  /// @dev Thrown when insufficient total weight for operation
  error InsufficientWeight();

  /// @dev Thrown when approver already exists
  error ApproverAlreadyExists();

  /// @dev Thrown when approver does not exist
  error ApproverDoesNotExist();

  /// @dev Thrown when deposit is paused
  error DepositPausedError();

  /// @dev Thrown when withdraw is paused
  error WithdrawPausedError();

  /// @dev Thrown when caller is not authorized
  error Unauthorized();

  /// @dev Thrown when on-chain bridge fee exceeds the user-supplied maxFee cap
  error FeeExceedsMax();

  /// @dev Thrown when a best-effort batch item fails without revert data
  error BatchItemFailedWithoutReason(uint256 index);

  // ============ VIEW FUNCTIONS ============

  function appUBalances(bytes32 uAssetId) external view returns (uint256);

  /// @dev Account nonces for signature replay protection: account address => nonce
  function nonces(address account) external view returns (uint256);

  /// @dev uAsset configuration mapping: uAsset id => TokenConfig
  function getUAssetConfig(bytes32 uAssetId) external view returns (TokenConfig memory);

  // ============ CORE OPERATIONS ============

  /// @dev Deposits Unified Assets into the exchange and credits the caller account
  function deposit(bytes32 uAssetId, uint256 uAmount) external;

  /// @dev Deposits Unified Assets into the exchange on behalf of a bridge request
  function depositForRequest(
    uint256 requestId,
    address account,
    bytes32 uAssetId,
    uint256 uAmount
  ) external override returns (address finalRouteReceiver);

  /// @dev Deposits Unified Assets into the exchange on behalf of another account
  function depositTo(address toAccount, bytes32 uAssetId, uint256 uAmount) external;

  /// @dev Withdraws Unified Assets from TradingGateway to FundingAccount using signature verification
  function withdraw(bytes32 intentHash, address account, bytes32 uAssetId, uint256 uAmount, uint256 deadline, bytes[] calldata signatures) external;

  /// @dev Withdraws Zipped Tokens directly to a destination chain using signature verification
  function withdrawToChain(
    bytes32 intentHash,
    address account,
    IZipperEndpoint.WithdrawRequest calldata request,
    uint256 deadline,
    bytes[] calldata gatewaySignatures
  ) external;

  /// @dev Withdraws multiple Unified Assets to FundingAccount using signature verification
  function withdrawBatch(WithdrawBatchItem[] calldata withdrawals, bool requireSuccess) external;

  /// @dev Withdraws multiple Zipped Tokens directly to destination chains using signature verification
  function withdrawToChainBatch(WithdrawToChainBatchItem[] calldata withdrawals, bool requireSuccess) external;

  // ============ CONFIGURATION FUNCTIONS ============

  /**
   * @dev Configures deposit and withdrawal permissions for a unified asset
   * @param uAssetId The id of the unified asset to configure
   * @param enabled Whether the unified asset should be enabled
   * @param depositAllowed Whether deposits should be allowed for this asset
   * @param withdrawAllowed Whether withdrawals should be allowed for this asset
   */
  function configUAsset(bytes32 uAssetId, bool enabled, bool depositAllowed, bool withdrawAllowed) external;

  /**
   * @dev Sets the deposit pause state
   * @param paused Whether to pause deposits
   */
  function setDepositPause(bool paused) external;

  /**
   * @dev Sets the withdraw pause state
   * @param paused Whether to pause withdrawals
   */
  function setWithdrawPause(bool paused) external;
}
