const TEST_ASSERTION_PREFIX = 'tier3net:test:assertion:';

export function buildTestAssertionSignature(expectedChallenge: string): string {
  return `${TEST_ASSERTION_PREFIX}${expectedChallenge}`;
}

export function matchesTestAssertionSignature(signature: string, expectedChallenge: string): boolean {
  return signature === buildTestAssertionSignature(expectedChallenge);
}
