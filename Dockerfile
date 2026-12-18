FROM golang:1-alpine AS source
WORKDIR /src
COPY go.mod go.sum main.go passwords.go network.go language.go login.html ./

FROM source AS tests
RUN go install gotest.tools/gotestsum@v1.13.0
COPY main_test.go security_test.go language_test.go ./
RUN mkdir /test-results && \
    (gotestsum --junitfile /test-results/go.junit.xml -- -count=1 ./...; \
    echo "$?" > /test-results/exit-code)

FROM scratch AS test-results
COPY --from=tests /test-results/go.junit.xml /go.junit.xml

FROM tests AS verified
RUN test "$(cat /test-results/exit-code)" = 0
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /pwbouncer .

FROM alpine:3
RUN apk add --no-cache ca-certificates
COPY --from=verified /pwbouncer /usr/local/bin/pwbouncer
USER 65532:65532
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/pwbouncer"]
