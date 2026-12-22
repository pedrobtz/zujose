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
#> MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAx9EREYgQqnG23+7zgxXE
#> PHF+onWqE9NKSIcxLrwbH9g1/Dr5uwS+L6aas+2a7gEt0gppRyidaC8+/ZxYAws2
#> nS8g/qwWwrhpZLJssiTqL3o/e6IWqFxUkSoAmTelJ+8ao4MqkMEd7Nyoh76tnOtz
#> kViZq3UEN86FUOJoNXps7i0G7KU93wgJyzWziOuaNMowysNcpvGkTsLWyX/QKiOT
#> KeUz4SS07X+KTqGJJTU24u6p/uzEO4D0bEpaf1EVe2aiSld86v73vfeMlQnGXdmh
#> THnEl96vKd5JjK451RnBxDW1PQVtgMlR3+zt9bm9w/Jx+4MNFjo4fabtbZnDE7xT
#> 8wIDAQAB
#> -----END PUBLIC KEY-----
```
