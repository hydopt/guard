#!/usr/bin/bash

go get -u ./...
go mod tidy

cd sqlstore
go get -u ./...
go mod tidy

cd ../firestore

go get -u ./...
go mod tidy
cd ..

