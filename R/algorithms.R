# The algorithm table (design §6): every JWA identifier zujose knows. One
# that this version of zujose does not implement is reported as unsupported,
# never silently skipped. Imports requires zucrypt (>= 0.1.1), which has
# every primitive zujose uses, so nothing here depends on the installed
# zucrypt (#47).

jwa_table <- function() {
  rows <- list(
    # JWS (RFC 7518 §3.1).
    c("HS256", "signature"),
    c("HS384", "signature"),
    c("HS512", "signature"),
    c("RS256", "signature"),
    c("RS384", "signature"),
    c("RS512", "signature"),
    c("PS256", "signature"),
    c("PS384", "signature"),
    c("PS512", "signature"),
    c("ES256", "signature"),
    c("ES384", "signature"),
    c("ES512", "signature"),
    # JWE key management (RFC 7518 §4.1).
    c("dir", "key management"),
    c("A128KW", "key management"),
    c("A192KW", "key management"),
    c("A256KW", "key management"),
    c("A128GCMKW", "key management"),
    c("A192GCMKW", "key management"),
    c("A256GCMKW", "key management"),
    c("PBES2-HS256+A128KW", "key management"),
    c("PBES2-HS384+A192KW", "key management"),
    c("PBES2-HS512+A256KW", "key management"),
    c("RSA-OAEP", "key management"),
    c("RSA-OAEP-256", "key management"),
    c("RSA1_5", "key management"),
    c("ECDH-ES", "key management"),
    c("ECDH-ES+A128KW", "key management"),
    c("ECDH-ES+A192KW", "key management"),
    c("ECDH-ES+A256KW", "key management"),
    # JWE content encryption (RFC 7518 §5.1).
    c("A128CBC-HS256", "content encryption"),
    c("A192CBC-HS384", "content encryption"),
    c("A256CBC-HS512", "content encryption"),
    c("A128GCM", "content encryption"),
    c("A192GCM", "content encryption"),
    c("A256GCM", "content encryption")
  )
  data.frame(
    algorithm = vapply(rows, `[[`, "", 1L),
    kind = vapply(rows, `[[`, "", 2L)
  )
}

# The identifiers this version of zujose has code for.
implemented_algorithms <- c(
  "HS256",
  "HS384",
  "HS512",
  "dir",
  "A128KW",
  "A192KW",
  "A256KW",
  "A128CBC-HS256",
  "A192CBC-HS384",
  "A256CBC-HS512",
  "A128GCM",
  "A192GCM",
  "A256GCM",
  "A128GCMKW",
  "A192GCMKW",
  "A256GCMKW",
  "PBES2-HS256+A128KW",
  "PBES2-HS384+A192KW",
  "PBES2-HS512+A256KW",
  "RS256",
  "RS384",
  "RS512",
  "PS256",
  "PS384",
  "PS512",
  "RSA-OAEP",
  "RSA-OAEP-256",
  "RSA1_5",
  "ES256",
  "ES384",
  "ES512",
  "ECDH-ES",
  "ECDH-ES+A128KW",
  "ECDH-ES+A192KW",
  "ECDH-ES+A256KW"
)

#' Algorithms zujose supports
#'
#' `zujose_info()` lists every JOSE algorithm zujose knows and whether this
#' version of zujose implements it. zujose requires a zucrypt that provides
#' every primitive it uses, so an implemented algorithm is always available.
#' Using one that is not raises `zujose_unsupported_error`.
#'
#' @returns A data frame with columns `algorithm`, `kind` (`"signature"`,
#'   `"key management"` or `"content encryption"`) and `available`.
#' @export
#' @examples
#' info <- zujose_info()
#' info[info$available, ]
zujose_info <- function() {
  table <- jwa_table()
  table$available <- table$algorithm %in% implemented_algorithms
  table
}

# Validate the caller's allow-list (design §8.2, D2). It has no default,
# names only algorithms of the expected kind, and never "none".
check_algorithms <- function(algorithms, kind, arg = "algorithms", call) {
  table <- jwa_table()
  known <- table$algorithm[table$kind %in% kind]
  ok <- is.character(algorithms) &&
    length(algorithms) > 0L &&
    !anyNA(algorithms) &&
    all(algorithms %in% known)
  if (!ok) {
    abort_zujose(
      "policy",
      sprintf(
        paste0(
          "`%s` must name %s algorithms from RFC 7518; ",
          "\"none\" is never allowed."
        ),
        arg,
        paste(kind, collapse = " or ")
      ),
      call = call
    )
  }
  invisible(algorithms)
}

# Refuse an algorithm zujose does not know or does not implement.
check_available <- function(alg, call) {
  info <- zujose_info()
  row <- info[info$algorithm == alg, ]
  if (nrow(row) == 0L) {
    abort_zujose(
      "policy",
      "The token's algorithm is not a JOSE algorithm zujose knows.",
      call = call
    )
  }
  if (!row$available) {
    abort_unsupported(alg, call = call)
  }
  invisible(alg)
}
