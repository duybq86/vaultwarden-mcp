# Runs in `odoo shell` of a throwaway database: makes the users of the test and prints the passkeys made for it as JSON.
import base64, json, os
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat

b64 = lambda b: base64.urlsafe_b64encode(b).decode().rstrip("=")
params = env["ir.config_parameter"].sudo()
put = getattr(params, "set_str", None) or params.set_param
put("web.base.url", os.environ["TEST_URL"])
put("web.base.url.freeze", "True")


def user(login):
    group = [(6, 0, [env.ref("base.group_user").id])]
    return env["res.users"].create(
        {"name": login, "login": login, "password": os.environ["TEST_PASSWORD"], "group_ids": group})


user(os.environ["TEST_USER"])
# one for each browser: Odoo takes a code once, whoever sends it
coded = ("coded@example.test", "coded2@example.test", "coded3@example.test")
for login in coded:
    env.cr.execute("UPDATE res_users SET totp_secret = %s WHERE id = %s", (os.environ["TEST_SEED"], user(login).id))



def passkey(login):
    key = ec.generate_private_key(ec.SECP256R1())
    xy = key.public_key().public_numbers()
    # COSE_Key: EC2, ES256, P-256
    cose = bytes.fromhex("a5010203262001215820") + xy.x.to_bytes(32, "big") + bytes.fromhex("225820") + xy.y.to_bytes(32, "big")
    ident = b64(os.urandom(16))
    env.cr.execute(
        "INSERT INTO auth_passkey_key (name, credential_identifier, public_key, sign_count, create_uid, create_date)"
        " VALUES ('k', %s, %s, 0, %s, now())",
        (ident, base64.urlsafe_b64encode(cose).decode(), user(login).id))
    der = key.private_bytes(Encoding.DER, PrivateFormat.PKCS8, NoEncryption())
    return {"id": ident, "key": b64(der)}


# one for each browser too: of two sign-ins with one passkey at the same moment, Odoo refuses one
keys = {login: passkey("passkey-" + login) for login in coded}
env.cr.commit()
print("PASSKEY " + json.dumps(keys))
