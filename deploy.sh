#!/bin/sh
set -eu
source .env
export GOOS=linux
export GOARCH=amd64
go build
rsync -P .env tlsrouter ${DEPLOY_HOST}:apps/tlsrouter/
