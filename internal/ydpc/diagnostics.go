package ydpc

import "ctyun-dashboard/internal/config"

func CheckInputs() map[string]error {
	_, soho := readSOHO()
	_, cem := readCEM()
	_, scg := readSCG()
	_, zte := config.ReadUAS("ydpc-zte.json")
	_, ini := readCAGKey()
	_, terminal := terminalID(false)
	return map[string]error{"soho": soho, "cem": cem, "scg": scg, "zte": zte, "homeINI": ini, "terminal": terminal}
}

// DataPlanePath reports an observed route only. Never start a probe or guess
// the inner address family from the outer gateway.
func (c *Client) DataPlanePath(id string) string {
	c.mu.Lock()
	task := c.dataPlaneTasks[id]
	c.mu.Unlock()
	if task == nil {
		return ""
	}
	task.mu.Lock()
	defer task.mu.Unlock()
	return task.path
}
