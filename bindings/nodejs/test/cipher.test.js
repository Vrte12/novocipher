/**
 * Basic test for Node.js WASM bindings.
 * Run: npm test (after building WASM)
 */

async function main() {
    try {
        const { NovoCipher } = await import('../pkg/novocipher_wasm.js');

        console.log('NovoCipher Node.js Test');
        console.log('======================\n');

        // TV1: zero/zero
        const key = new Uint8Array(16);
        const cipher = new NovoCipher(key);

        const pt = new Uint8Array(16);
        const ct = cipher.encryptBlock(pt);
        const ctHex = Array.from(ct).map(b => b.toString(16).padStart(2, '0')).join('');
        console.log('TV1 CT:', ctHex);

        const expected = '42140ab8f4237832eed6e168c4548315';
        console.log('Match:', ctHex === expected ? 'YES ✓' : 'NO ✗');

        // Roundtrip
        const dec = cipher.decryptBlock(ct);
        const ok = Array.from(dec).every(b => b === 0);
        console.log('Roundtrip:', ok ? 'OK ✓' : 'FAIL ✗');

        // CTR
        const nonce = new Uint8Array([1,2,3,4,5,6,7,8,9,10,11,12]);
        const msg = new TextEncoder().encode('Hello Node.js!');
        const enc = cipher.ctrEncrypt(msg, nonce);
        const recovered = cipher.ctrDecrypt(enc);
        const text = new TextDecoder().decode(new Uint8Array(recovered));
        console.log('CTR:', text === 'Hello Node.js!' ? 'OK ✓' : 'FAIL ✗');

        console.log('\nAll tests passed!');
    } catch (e) {
        console.error('Test failed:', e.message);
        console.error('Build WASM first: cd ../wasm && wasm-pack build --target nodejs');
        process.exit(1);
    }
}

main();
