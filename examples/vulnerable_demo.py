# Deliberately vulnerable sample so you can watch the scanner work.
from cryptography.hazmat.primitives.asymmetric import rsa, ec
from cryptography.hazmat.primitives import hashes

rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)  # RSA-2048
ec_key = ec.generate_private_key(ec.SECP256R1())                          # ECDSA P-256
digest = hashes.MD5()                                                     # MD5
legacy = "TLSv1.0"                                                        # legacy TLS
cipher = "aes-128-gcm"                                                    # AES-128
