package containers

import (
	"context"
	"fmt"

	"github.com/moby/moby/api/types/network"
	"github.com/testcontainers/testcontainers-go"
)

type mappedContainer struct {
	container testcontainers.Container
	host      string
	port      network.Port
}

// startMapped starts a container and finds its host and mapped port. If any of this fails, no container is left behind.
func startMapped(ctx context.Context, req *testcontainers.ContainerRequest, service, port string) (res mappedContainer, err error) {
	c, err := testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{
		ContainerRequest: *req,
		Started:          true,
	})
	defer func() {
		if err != nil {
			_ = testcontainers.TerminateContainer(c, testcontainers.StopTimeout(0)) // works after the end of ctx too
		}
	}()
	if err != nil {
		return mappedContainer{}, fmt.Errorf("failed to create %s container: %w", service, err)
	}

	host, err := c.Host(ctx)
	if err != nil {
		return mappedContainer{}, fmt.Errorf("failed to get container host: %w", err)
	}

	mapped, err := c.MappedPort(ctx, port)
	if err != nil {
		return mappedContainer{}, fmt.Errorf("failed to get mapped port: %w", err)
	}

	return mappedContainer{container: c, host: host, port: mapped}, nil
}
