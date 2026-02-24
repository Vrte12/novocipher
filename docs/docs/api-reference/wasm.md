# WASM API

See `bindings/wasm/src/lib.rs` for the wasm-bindgen interface.

```javascript
import init, { NovoCipherWasm } from '@novocipher/wasm';

await init();
const cipher = NovoCipherWasm.new("00000000000000000000000000000000");
const ct = cipher.encrypt_hex("00000000000000000000000000000000");
```
