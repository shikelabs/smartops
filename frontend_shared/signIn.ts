export type LoginValues = { username: string; password: string; otp?: string };

export type SignInIssue = 'signInCodeRequired' | 'signInCodeDenied' |
  'signInDenied' | 'signInOffline' | 'signInLimited' | 'signInError';

// The sign-in form stays mounted during a locale switch. Keep only a safe,
// language-independent message key, never an upstream response or user input.
export function signInIssue(error: unknown, submittedCode = false): SignInIssue {
  const status = error instanceof Error && 'status' in error ? error.status : undefined;
  if (status === 428) return 'signInCodeRequired';
  if (status === 403 && submittedCode) return 'signInCodeDenied';
  if (status === 401 || status === 403) return 'signInDenied';
  if (status === 429) return 'signInLimited';
  if (error instanceof TypeError || (typeof status === 'number' && status >= 500)) return 'signInOffline';
  return 'signInError';
}
