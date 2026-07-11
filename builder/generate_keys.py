"""
generate_keys.py
Run ONCE, on the builder machine (or any trusted machine), to create the
RSA-4096 keypair used to sign Threat Intel packages.

- private_key.pem  -> stays on the builder machine ONLY. Never copy this
                       into the offline VulnIntel install.
- public_key.pem   -> copy this into updater/public_key.pem inside the
                       VulnIntel repo before deployment. This is what lets
                       the offline app verify signatures with zero network access.
"""
import os
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

OUT_DIR = os.path.join(os.path.dirname(__file__), "keys")
os.makedirs(OUT_DIR, exist_ok=True)

private_key = rsa.generate_private_key(public_exponent=65537, key_size=4096)
public_key = private_key.public_key()

priv_path = os.path.join(OUT_DIR, "private_key.pem")
pub_path = os.path.join(OUT_DIR, "public_key.pem")

with open(priv_path, "wb") as f:
    f.write(private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ))

with open(pub_path, "wb") as f:
    f.write(public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ))

print(f"Private key (keep secret, builder machine only): {priv_path}")
print(f"Public key  (bundle into updater/public_key.pem): {pub_path}")
