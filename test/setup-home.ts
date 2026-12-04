/**
 * Loaded before every test (`--import`). Tests point HOME at a temp folder so they never touch
 * the real home, but on Windows `os.homedir()` reads USERPROFILE, not HOME. There it follows
 * HOME instead, also when a test changes HOME later, and processes the tests spawn load this
 * file too (NODE_OPTIONS). Does nothing on macOS and Linux.
 */
import os from "node:os";
import { syncBuiltinESMExports } from "node:module";

if (process.platform === "win32") {
  const real = os.homedir;
  os.homedir = () => process.env.HOME || real();
  syncBuiltinESMExports();
  const self = `--import=${new URL(import.meta.url).href}`;
  const opts = process.env.NODE_OPTIONS ?? "";
  if (!opts.includes(self)) process.env.NODE_OPTIONS = `${opts} ${self}`.trim();
}
