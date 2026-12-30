export const BLOCK_TARGET_MS = 60_000;
export const BLOCKS_PER_DAY = 1440;
export const HALVING_INTERVAL = 2_102_400;
export const SATS_PER_BXL = 100_000_000;
export const COINBASE_MATURITY = 100;
export const SOURCE_URL = 'https://github.com/bdlxs/bxl-explorer';

export const BXL_ADDRESS = { hrp: 'bxl', pubKeyHash: 53, scriptHash: 73 };

export function blockSubsidy(height: number): number {
  if (height <= 0) {
    return 0;
  }
  if (height < 10_000) {
    return 50 * SATS_PER_BXL;
  }
  return Math.floor(25 * SATS_PER_BXL / 2 ** Math.floor(height / HALVING_INTERVAL));
}

// Mirrors mainnet params::cpu() and consensus::algo in BDLXS.
export function blockAlgorithm(height: number, version: number): 'SHA-256d' | 'RandomX' | null {
  if (height < 10_100 || (version & 0x0f00) === 0) {
    return 'SHA-256d';
  }
  return (version & 0x0f00) === 0x0200 ? 'RandomX' : null;
}

export function blockColors(height: number, version: number): [string, string] {
  return blockAlgorithm(height, version) === 'RandomX' ? ['#237d74', '#2a9f93'] : ['#c8463f', '#ff7a59'];
}
