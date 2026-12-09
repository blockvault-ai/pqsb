/**
 * @blockvault-ai/pqsb: post-quantum Bitcoin vaults (PQSB-segwit with tags
 * over groups, SPEC.md). Runtime entries:
 *   - browser: a module Worker that imports '@blockvault-ai/pqsb/worker',
 *     passed to createPqsbClient;
 *   - Node: createNodeClient from '@blockvault-ai/pqsb/node';
 *   - in-thread: inlinePort from '@blockvault-ai/pqsb/inline'.
 */
export type {
  PqsbClient,
  PqsbClientOptions,
  PqsbPort,
  SpendRequest,
  VaultInfo,
  VaultRequest,
} from './client.ts';
export { createPqsbClient } from './client.ts';
export type {
  CancelResult,
  CreateVaultResult,
  EstimateSpendResult,
  PqsbBackend,
  PqsbErrorCode,
  PqsbNetwork,
  PqsbOutput,
  PqsbProgress,
  PqsbRequest,
  PqsbResponse,
  PqsbResult,
  SelftestResult,
  SpendVaultResult,
} from './messages.ts';
export { PROTOCOL_VERSION, PqsbError, vsizeOf } from './messages.ts';
