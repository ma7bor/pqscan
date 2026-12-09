from cryptography.hazmat.primitives.asymmetric import ec, ed25519


def new_signing_key():
    return ed25519.Ed25519PrivateKey.generate()


def new_exchange_key():
    return ec.generate_private_key(ec.SECP256R1())
