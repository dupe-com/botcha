/**
 * Curl command — solve a BOTCHA challenge and make an authenticated curl request
 * 
 * Example: botcha curl https://api.example.com/protected -X POST -d '{"query":"test"}'
 * Automatically acquires a BOTCHA token and injects the Authorization header.
 */
import { spawnSync } from 'node:child_process';
import { BotchaClient } from '@dupecom/botcha/client';
import { Output } from '../lib/output.js';
import { loadConfig, resolve } from '../lib/config.js';

export interface CurlOptions {
  url?: string;
  appId?: string;
  type?: string;
  verbose?: boolean;
  quiet?: boolean;
}

export async function curlCommand(
  targetUrl: string,
  passthroughArgs: string[],
  options: CurlOptions,
): Promise<void> {
  const config = loadConfig();
  const baseUrl = resolve(options.url, config.url) || 'https://botcha.ai';
  const appId = resolve(options.appId, config.app_id);

  const output = new Output(options);

  try {
    // Step 1: Acquire token
    output.debug(`BOTCHA service: ${baseUrl}`);
    output.debug(`App ID: ${appId || '(none)'}`);
    output.debug('Solving challenge...');

    const startTime = Date.now();

    const client = new BotchaClient({
      baseUrl: new URL(baseUrl).origin,
      appId,
    });

    const token = await client.getToken();
    const solveTime = Date.now() - startTime;

    if (options.verbose) {
      output.success(`Token acquired in ${solveTime}ms`);
    }

    // Step 2: Build curl arguments (passed directly to curl without a shell)
    // The Authorization header is injected; user can still add their own headers
    const curlArgs: string[] = [
      '-H', `Authorization: Bearer ${token}`,
      ...passthroughArgs,
      targetUrl,
    ];

    if (options.verbose) {
      const displayArgs: string[] = [
        '-H', `Authorization: Bearer ${redactToken(token)}`,
        ...passthroughArgs,
        targetUrl,
      ];
      const displayCmd = ['curl', ...displayArgs.map(formatArgForDisplay)].join(' ');
      output.debug(`Running: ${displayCmd}`);
      console.log(); // blank line before curl output
    }

    // Step 3: Execute curl directly without invoking a shell, inheriting stdio for streaming output
    const result = spawnSync('curl', curlArgs, { stdio: 'inherit' });
    if (result.error) {
      throw result.error;
    }
    if (result.status !== null && result.status !== 0) {
      process.exit(result.status);
    }
    if (result.signal) {
      process.exit(1);
    }

  } catch (error) {
    output.error(`Failed: ${error instanceof Error ? error.message : String(error)}`);
    process.exit(1);
  }
}

/** Redact a Bearer token for safe verbose display */
function redactToken(token: string): string {
  if (token.length <= 8) {
    return '<redacted>';
  }
  return `${token.slice(0, 6)}...<redacted>`;
}

/** Format a single argument for verbose display only (never passed to a shell) */
function formatArgForDisplay(arg: string): string {
  if (/^[a-zA-Z0-9_\-=:/.@,+%]+$/.test(arg)) {
    return arg;
  }
  return `'${arg.replace(/'/g, "'\\''")}'`;
}
