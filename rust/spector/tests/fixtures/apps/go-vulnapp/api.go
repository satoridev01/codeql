package main

import (
	"fmt"
	"net/http"
	"os/exec"
	"path/filepath"

	"github.com/gin-gonic/gin"
)

type user struct {
	ID   int    `json:"id"`
	Name string `json:"name"`
}

type lookupRequest struct {
	Domain string `json:"domain" binding:"required"`
}

// apiRouter is the gin engine behind /api/: one route group whose inputs come from a path
// parameter, a JSON body and a query parameter. In gin's debug mode (the default unless
// GIN_MODE=release) it prints its route table on startup.
func (a *app) apiRouter() http.Handler {
	engine := gin.New()
	engine.Use(gin.Recovery())
	v1 := engine.Group("/api/v1")
	{
		v1.GET("/users/:name", a.apiUser)
		v1.POST("/lookup", apiLookup)
		v1.GET("/export", apiExport)

		v1.GET("/safe/users/:name", a.apiSafeUser)
		v1.POST("/safe/lookup", apiSafeLookup)
	}
	return engine
}

// CWE-89 through a gin path parameter.
func (a *app) apiUser(c *gin.Context) {
	query := fmt.Sprintf("SELECT id, name FROM users WHERE name = '%s'", c.Param("name"))
	a.writeUsers(c, query)
}

// The correct version: a bound parameter.
func (a *app) apiSafeUser(c *gin.Context) {
	a.writeUsers(c, "SELECT id, name FROM users WHERE name = ?", c.Param("name"))
}

func (a *app) writeUsers(c *gin.Context, query string, args ...any) {
	rows, err := a.db.Query(query, args...)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	defer rows.Close()
	users := []user{}
	for rows.Next() {
		var u user
		if rows.Scan(&u.ID, &u.Name) == nil {
			users = append(users, u)
		}
	}
	c.JSON(http.StatusOK, users)
}

// CWE-78 through a JSON body bound by gin.
func apiLookup(c *gin.Context) {
	var req lookupRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	out, _ := exec.Command("sh", "-c", "echo resolving "+req.Domain).CombinedOutput()
	c.JSON(http.StatusOK, gin.H{"output": string(out)})
}

// The correct version: no shell, the domain is one argument.
func apiSafeLookup(c *gin.Context) {
	var req lookupRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	out, _ := exec.Command("echo", "resolving", req.Domain).CombinedOutput()
	c.JSON(http.StatusOK, gin.H{"output": string(out)})
}

// CWE-22 (read) through gin's c.File: http.ServeFile refuses ".." in the request's URL path,
// not in the file name it is handed, and the name comes from the query.
func apiExport(c *gin.Context) {
	c.File(filepath.Join(publicDir, c.Query("file")))
}
