package node

import (
	"fmt"
	log "github.com/sirupsen/logrus"

	"github.com/InazumaV/V2bX/api/panel"
	"github.com/InazumaV/V2bX/conf"
	vCore "github.com/InazumaV/V2bX/core"
)

type Node struct {
	controllers     []*Controller
	trafficStateDir string
}

func New(trafficStateDir string) *Node {
	return &Node{trafficStateDir: trafficStateDir}
}

func (n *Node) Start(nodes []conf.NodeConfig, core vCore.Core) (startErr error) {
	defer func() {
		if startErr != nil {
			n.Close()
		}
	}()
	n.controllers = make([]*Controller, len(nodes))
	for i := range nodes {
		p, err := panel.New(&nodes[i].ApiConfig)
		if err != nil {
			return err
		}
		// Register controller service
		n.controllers[i] = NewController(core, p, &nodes[i].Options)
		n.controllers[i].trafficStateDir = n.trafficStateDir
		err = n.controllers[i].Start()
		if err != nil {
			return fmt.Errorf("start node controller [%s-%s-%d] error: %s",
				nodes[i].ApiConfig.APIHost,
				nodes[i].ApiConfig.NodeType,
				nodes[i].ApiConfig.NodeID,
				err)
		}
	}
	return nil
}

func (n *Node) Close() {
	for _, c := range n.controllers {
		if c == nil {
			continue
		}
		err := c.Close()
		if err != nil {
			log.WithError(err).Error("Close node controller failed")
		}
	}
	n.controllers = nil
}
