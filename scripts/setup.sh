#!/usr/bin/env bash
# Builds liboqs 0.16 with the ABEERSSS algorithms + test binaries, and fetches Wycheproof vectors.
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p third_party
LIBOQS_COMMIT=3a9a81ea176ff0a2856cde063334b4a0322be21a  # liboqs main, reports 0.16.0 (exact build used for results/)
if [ ! -d third_party/liboqs ]; then
  git init -q third_party/liboqs
  git -C third_party/liboqs fetch -q --depth 1 https://github.com/open-quantum-safe/liboqs.git "$LIBOQS_COMMIT"
  git -C third_party/liboqs checkout -q FETCH_HEAD
fi
[ -d third_party/wycheproof ] || git clone --depth 1 https://github.com/C2SP/wycheproof.git third_party/wycheproof
ALGS="KEM_ml_kem_768;KEM_classic_mceliece_348864;SIG_ml_dsa_65;SIG_slh_dsa_pure_sha2_128f"
cd third_party/liboqs
cmake -GNinja -B b -DBUILD_SHARED_LIBS=ON -DOQS_BUILD_ONLY_LIB=ON -DOQS_ENABLE_KEM_CLASSIC_MCELIECE=ON \
      -DOQS_MINIMAL_BUILD="$ALGS" -DCMAKE_INSTALL_PREFIX="$PWD/../oqs"
ninja -C b install
cmake -GNinja -B build2 -DOQS_BUILD_ONLY_LIB=OFF -DOQS_ENABLE_KEM_CLASSIC_MCELIECE=ON -DOQS_MINIMAL_BUILD="$ALGS"
ninja -C build2 kat_kem kat_sig vectors_kem vectors_sig
cd ../..
pip install -r requirements.txt
