# TLS router

This is a very simple TLS forwarder which accepts TLS connection, reads the server name from ClientHello and then
redirects connection forward. This is useful when the applications behind are listening TLS directly and not TLS
termination is required.

Compile with `go build` and configure through environment variables `HOST_nnn`. App also respects .env file.
