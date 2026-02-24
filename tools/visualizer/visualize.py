"""
Visualize NovoCipher round transformations.

Requires: pip install matplotlib numpy
"""

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..", "reference", "src"))


def main():
    try:
        import matplotlib.pyplot as plt
        import numpy as np
    except ImportError:
        print("Install matplotlib and numpy: pip install matplotlib numpy")
        return

    from novocipher import expand_key, encrypt_block_expanded
    from novocipher.encrypt import _qsub, _byte_mix, _key_add
    from novocipher.core import ca_step

    key = b"\x00" * 16
    pt = b"\x00" * 15 + b"\x01"
    ek = expand_key(key)

    # Track state through rounds
    states = []
    state = list(pt)
    states.append(state[:])
    ca_state = ek.ca_init[:]

    for t in range(ek.num_rounds - 1):
        state = _qsub(state, ek.palette, ca_state, ek.round_constants[t])
        state = _byte_mix(state)
        state = _key_add(state, ek.round_keys[t])
        states.append(state[:])
        ca_state = ca_step(ca_state, ek.round_keys[t][0] & 0x07)

    # Final round
    state = _qsub(state, ek.palette, ca_state, ek.round_constants[ek.num_rounds-1])
    state = _key_add(state, ek.round_keys[ek.num_rounds-1])
    state = _key_add(state, ek.round_keys[ek.num_rounds])
    states.append(state[:])

    # Plot
    data = np.array(states, dtype=np.uint8)
    fig, ax = plt.subplots(figsize=(12, 8))
    im = ax.imshow(data, aspect='auto', cmap='viridis')
    ax.set_xlabel('Byte Position')
    ax.set_ylabel('Round')
    ax.set_title('NovoCipher State Evolution (single bit input)')
    plt.colorbar(im, label='Byte Value')
    plt.tight_layout()
    plt.savefig('novocipher_rounds.png', dpi=150)
    print("Saved: novocipher_rounds.png")
    plt.show()


if __name__ == "__main__":
    main()
