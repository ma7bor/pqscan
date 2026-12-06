// Not cryptography: a string that only looks like an algorithm name.
class NotCrypto { String s = "RSA"; Object c = Cipher.getInstance("AES/GCM/NoPadding"); }
