# Write a key as PEM

`jwk_pem()` writes an RSA, EC or X25519 key as PEM: the public key as
SubjectPublicKeyInfo (`PUBLIC KEY`), or with `private = TRUE` the
private key as PKCS#8 (`PRIVATE KEY`), byte for byte as OpenSSL writes
them.

## Usage

``` r
jwk_pem(key, private = FALSE)
```

## Arguments

- key:

  An RSA, EC or X25519 `jwk`.

- private:

  Whether to write the private key.

## Value

A single string.

## Secrets in memory

zujose is pure R, and so are its keys: an `oct` secret, and the private
members of an RSA, EC or X25519 key, are ordinary R vectors. R copies
vectors freely and has no way to wipe one, so a secret may stay in
memory after the key is gone, and may reach a saved workspace or a core
dump. zujose never prints secret members and never puts them in an error
message, but it cannot do more than that. Keep long-lived secrets out of
saved workspaces (`.RData`) and load them from a secret store when they
are needed.

## See also

[`as_jwk()`](https://pedrobtz.github.io/zujose/reference/as_jwk.md),
which reads PEM.

## Examples

``` r
key <- jwk_generate("RSA")
cat(jwk_pem(key))
#> -----BEGIN PUBLIC KEY-----
#> MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAkIUE8AoNXb3qdvFO3yD3
#> GyY+Q9uscvkMxv7uqa30Z9qdTykdEMPBK+vSb8xHJLTEiWxFcd2pBls7KM9SX/b0
#> hOAsLL9tKCwT/cQ1MbI8/+P5ArF/e4VUUxupOlaRsL4FD3cGXjtkO7s/DdTwOomR
#> pNjur4jjH/8cmEDeio0KX9oVCCaUSBUxJEVZhFdxrg+PDMsbSX0RoIFc8qo1eh38
#> US0693RkYQ93WLur9uvJtRhOy4u2XhVLUzarG6RRc6R4FJRNJ+Ly2+uZb8iYYrlw
#> tTr9vMheb3p49SKQTA1Ljy5S3SNpVs347EuH2v4Q72V2TZm8w2K3r174VKd2krUL
#> cQIDAQAB
#> -----END PUBLIC KEY-----
```
