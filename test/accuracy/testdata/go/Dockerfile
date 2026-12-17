FROM golang:1.22 AS b
WORKDIR /src
COPY main.go .
RUN go mod init example.com/invgo && go get github.com/gin-gonic/gin@v1.9.0 golang.org/x/net@v0.10.0 && go mod tidy && CGO_ENABLED=0 go build -o /invgo . \
 && CGO_ENABLED=0 go build -ldflags=-s -o /invgo-stripped . && go version -m /invgo > /invgo.modinfo
FROM gcr.io/distroless/static-debian12
COPY --from=b /invgo /invgo-stripped /invgo.modinfo /
CMD ["/invgo"]
