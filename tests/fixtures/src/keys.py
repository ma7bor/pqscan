from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa

rsa.generate_private_key(public_exponent=65537, key_size=2048)
ec.generate_private_key(ec.SECP256R1())
ed25519.Ed25519PrivateKey.generate()
