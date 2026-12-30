export const BXL_ADDRESS_REGEX = /^(?:[NW][a-km-zA-HJ-NP-Z1-9]{33}|bxl1[ac-hj-np-z02-9]{7,86}|BXL1[AC-HJ-NP-Z02-9]{7,86}|04[a-fA-F0-9]{128}|0[23][a-fA-F0-9]{64})$/;

export function normalizeBxlAddress(address: string): string {
  return address.startsWith('BXL1') ? address.toLowerCase() : address;
}
