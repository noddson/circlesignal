# Third-party notices

CircleSignal vendors the following browser-side QR components so setup codes and camera frames can remain local and the feature can work after the page has loaded.

## qrcode-generator 2.0.4

Copyright (c) 2009 Kazuhiko Arase
Source: https://github.com/kazuhikoarase/qrcode-generator
License: MIT

Permission is hereby granted, free of charge, to any person obtaining a copy of this software and associated documentation files (the "Software"), to deal in the Software without restriction, including without limitation the rights to use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the Software, and to permit persons to whom the Software is furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.

## jsQR 1.4.0

Source: https://github.com/cozmo/jsQR
License: Apache-2.0

The complete Apache-2.0 license is included at `vendor/jsQR-LICENSE.txt`.

## Browser cryptography bundle

`vendor/browser-crypto.mjs` bundles MIT-licensed portions of `@hpke/core` 1.10.1, `@hpke/common` 1.13.0, `@hpke/hybridkem-x-wing` 0.7.1, `mlkem` 2.7.2, and `@noble/hashes` 2.5.0 from the locked npm dependencies. The original license notices are in `vendor/browser-crypto-LICENSE.txt`. Rebuild the checked-in bundle with `npm ci --ignore-scripts` and `npm run build:crypto`.
