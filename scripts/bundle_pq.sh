#!/bin/sh
# Makes src/leaktrace/web/pq.min.js: ML-DSA-87 and ML-KEM-1024 from noble-post-quantum (MIT), for the console's key requests.
# The library is not changed, only packed into one file. tests/test_browser_keys.py checks the result against NIST's vectors.
set -eu
here=$(cd "$(dirname "$0")/.." && pwd)
tmp=$(mktemp -d)
cd "$tmp"
echo '{"private":true}' > package.json
npm install --ignore-scripts --no-audit --no-fund --save-exact @noble/post-quantum@0.8.1 @noble/hashes@2.5.1 @noble/curves@2.5.2
npm install --no-audit --no-fund --save-exact esbuild@0.28.2
printf "export { ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';\nexport { ml_kem1024 } from '@noble/post-quantum/ml-kem.js';\n" > entry.js
npx esbuild entry.js --bundle --minify --format=iife --global-name=PQ --target=es2022 --legal-comments=none --outfile="$here/src/leaktrace/web/pq.min.js"
sha256sum "$here/src/leaktrace/web/pq.min.js"
