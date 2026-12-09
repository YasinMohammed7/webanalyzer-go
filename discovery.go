package webanalyze

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
)

func (wa *WebAnalyzer) lookupDiscoveryTechnology(name string) (string, *App) {
	name = strings.TrimSpace(name)

	for canonicalName, app := range wa.appDefs {
		if strings.EqualFold(canonicalName, name) {
			return canonicalName, &app
		}
	}

	return name, nil
}

func askOllama(ctx context.Context, prompt string) (string, error) {
	body, err := json.Marshal(map[string]any{
		"model":  "qwen3.5:4b",
		"stream": false,
		"think":  false,
		"format": "json",
		"messages": []map[string]string{
			{"role": "user", "content": prompt},
		},
		"options": map[string]any{
			"temperature": 0.0,
		},
	})
	if err != nil {
		return "", err
	}

	req, err := http.NewRequestWithContext(
		ctx, http.MethodPost, "http://127.0.0.1:11434/api/chat", bytes.NewReader(body),
	)
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		detail, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return "", fmt.Errorf("Ollama returned %s: %s", resp.Status, detail)
	}

	var reply struct {
		Message struct {
			Content string `json:"content"`
		} `json:"message"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&reply); err != nil {
		return "", err
	}
	return reply.Message.Content, nil
}
