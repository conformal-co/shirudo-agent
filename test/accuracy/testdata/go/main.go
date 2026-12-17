package main

import (
	"fmt"
	"time"

	"github.com/gin-gonic/gin"
	"golang.org/x/net/html"
)

func main() {
	_ = gin.New()
	_ = html.UnescapeString("x")
	fmt.Println("up")
	for {
		time.Sleep(time.Hour)
	}
}
