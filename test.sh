#!/bin/sh
set -eu
name="probe-$$"
echo 'Enter the dummy text hello when prompted. Approve Touch ID on retrieval.'
./touchkey register "$name"
trap './touchkey remove "$name"' EXIT
value=$(./touchkey get "$name")
[ "$value" = hello ] || { echo 'Dummy value mismatch'; exit 1; }
echo 'Now CANCEL the next Touch ID request.'
if ./touchkey get "$name" >/dev/null; then
  echo 'Unexpected success. Check whether a fresh prompt appeared and you cancelled it.'
  exit 1
fi
echo 'Dummy round trip passed. Second retrieval returned failure as expected.'
