// ============================================================
// Misaka Network - Tiered Fee System
// ============================================================
import { FeeTier, DEFAULT_FEE_TIERS } from '../types';

/**
 * Calculate the required fee for a given amount based on fee tiers.
 */
export function calculateFee(amount: number, tiers: FeeTier[] = DEFAULT_FEE_TIERS): number {
  if (amount <= 0) {
    throw new Error('Amount must be positive');
  }

  for (const tier of tiers) {
    if (amount <= tier.maxAmount) {
      return tier.fee;
    }
  }

  // Should not reach here if tiers are properly configured (last tier = Infinity)
  return tiers[tiers.length - 1].fee;
}

/**
 * Validate that a given fee matches the required fee for the amount.
 */
export function validateFee(amount: number, fee: number, tiers: FeeTier[] = DEFAULT_FEE_TIERS): boolean {
  const requiredFee = calculateFee(amount, tiers);
  // Use epsilon comparison for floating point
  return Math.abs(fee - requiredFee) < 1e-10;
}

/**
 * Get the tier info for a given amount.
 */
export function getFeeTier(amount: number, tiers: FeeTier[] = DEFAULT_FEE_TIERS): FeeTier {
  if (amount <= 0) {
    throw new Error('Amount must be positive');
  }

  for (const tier of tiers) {
    if (amount <= tier.maxAmount) {
      return tier;
    }
  }

  return tiers[tiers.length - 1];
}

/**
 * Display all fee tiers as a formatted table.
 */
export function formatFeeTiers(tiers: FeeTier[] = DEFAULT_FEE_TIERS): string {
  const lines = ['Fee Tiers:', '─'.repeat(50)];
  for (const tier of tiers) {
    const maxStr = tier.maxAmount === Infinity ? '∞' : tier.maxAmount.toLocaleString();
    lines.push(`  ${tier.label.padEnd(30)} → fee: ${tier.fee}`);
  }
  lines.push('─'.repeat(50));
  return lines.join('\n');
}

/**
 * Validate fee tier configuration.
 */
export function validateFeeTiers(tiers: FeeTier[]): boolean {
  if (tiers.length === 0) return false;
  
  // Check that tiers are sorted by maxAmount
  for (let i = 1; i < tiers.length; i++) {
    if (tiers[i].maxAmount <= tiers[i - 1].maxAmount) return false;
  }
  
  // Last tier should cover all remaining amounts
  if (tiers[tiers.length - 1].maxAmount !== Infinity) return false;
  
  // All fees must be positive
  for (const tier of tiers) {
    if (tier.fee < 0) return false;
  }
  
  return true;
}
