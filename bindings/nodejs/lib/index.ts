/**
 * NovoCipher Node.js bindings.
 *
 * Uses the WASM build for portability.
 * For native performance, use the C library via node-ffi.
 */

// This file will import from the WASM package once built.
// For now it's a placeholder.

export { NovoCipher } from '../pkg/novocipher_wasm.js';
