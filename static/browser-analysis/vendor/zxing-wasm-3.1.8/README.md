# ZXing WASM reader 3.1.8

This bundle contains the ES reader entry point, its shared glue, and the
reader-only WASM binary from the pinned npm release.

- npm artifact https://registry.npmjs.org/zxing-wasm/-/zxing-wasm-3.1.8.tgz
- npm integrity `sha512-FpxLK7/lfZrlnmqoRUZd+4qpVlYabsuPx6tRxzN7V/E9IwijQ1dOJSlJGHoA2Yc62hkdvzDD8+qjRPGUx+5j+g==`
- WASM SHA-256 `8451d7fe72f3d8e9ced56c7b6805e8bab88a0c218bfcd25c47c0a999e8188f3d`
- ZXing-C++ commit `f66b8ab4909e2ce33a1dc68add372e8d2ef99007`

`share.js` has one local modification. The default asset resolver fails
closed. The QR worker fetches the bundled binary from the same origin,
verifies its integrity, and passes the bytes to the reader.

The wrapper is MIT-licensed. ZXing-C++ and the upstream C++ bindings
are Apache-2.0 licensed. Both license texts are included.
