export OQS_INSTALL_PATH="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/third_party/oqs"
export LD_LIBRARY_PATH="$OQS_INSTALL_PATH/lib:${LD_LIBRARY_PATH:-}"
