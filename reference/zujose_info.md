# Algorithms zujose supports

`zujose_info()` lists every JOSE algorithm zujose knows and whether this
version of zujose implements it. zujose requires a zucrypt that provides
every primitive it uses, so an implemented algorithm is always
available. Using one that is not raises `zujose_unsupported_error`.

## Usage

``` r
zujose_info()
```

## Value

A data frame with columns `algorithm`, `kind` (`"signature"`,
`"key management"` or `"content encryption"`) and `available`.

## Examples

``` r
info <- zujose_info()
info[info$available, ]
#>             algorithm               kind available
#> 1               HS256          signature      TRUE
#> 2               HS384          signature      TRUE
#> 3               HS512          signature      TRUE
#> 4               RS256          signature      TRUE
#> 5               RS384          signature      TRUE
#> 6               RS512          signature      TRUE
#> 7               PS256          signature      TRUE
#> 8               PS384          signature      TRUE
#> 9               PS512          signature      TRUE
#> 10              ES256          signature      TRUE
#> 11              ES384          signature      TRUE
#> 12              ES512          signature      TRUE
#> 13                dir     key management      TRUE
#> 14             A128KW     key management      TRUE
#> 15             A192KW     key management      TRUE
#> 16             A256KW     key management      TRUE
#> 17          A128GCMKW     key management      TRUE
#> 18          A192GCMKW     key management      TRUE
#> 19          A256GCMKW     key management      TRUE
#> 20 PBES2-HS256+A128KW     key management      TRUE
#> 21 PBES2-HS384+A192KW     key management      TRUE
#> 22 PBES2-HS512+A256KW     key management      TRUE
#> 23           RSA-OAEP     key management      TRUE
#> 24       RSA-OAEP-256     key management      TRUE
#> 25             RSA1_5     key management      TRUE
#> 26            ECDH-ES     key management      TRUE
#> 27     ECDH-ES+A128KW     key management      TRUE
#> 28     ECDH-ES+A192KW     key management      TRUE
#> 29     ECDH-ES+A256KW     key management      TRUE
#> 30      A128CBC-HS256 content encryption      TRUE
#> 31      A192CBC-HS384 content encryption      TRUE
#> 32      A256CBC-HS512 content encryption      TRUE
#> 33            A128GCM content encryption      TRUE
#> 34            A192GCM content encryption      TRUE
#> 35            A256GCM content encryption      TRUE
```
