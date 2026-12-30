package containers

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/docker/go-connections/nat"
	"github.com/stretchr/testify/require"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"
)

// PostgresTestContainer is a wrapper around a testcontainers.Container that provides a PostgreSQL server
type PostgresTestContainer struct {
	Container testcontainers.Container
	Host      string
	Port      nat.Port
	User      string
	Password  string
	Database  string
}

// NewPostgresTestContainer creates a new PostgreSQL test container with default settings
func NewPostgresTestContainer(ctx context.Context, t *testing.T) *PostgresTestContainer {
	t.Helper()
	return NewPostgresTestContainerWithDB(ctx, t, "test")
}

// NewPostgresTestContainerE creates a new PostgreSQL test container with default settings.
// Returns error instead of using require.NoError, suitable for TestMain usage.
func NewPostgresTestContainerE(ctx context.Context) (*PostgresTestContainer, error) {
	return NewPostgresTestContainerWithDBE(ctx, "test")
}

// NewPostgresTestContainerWithDB creates a new PostgreSQL test container with a specific database name
func NewPostgresTestContainerWithDB(ctx context.Context, t *testing.T, dbName string) *PostgresTestContainer {
	t.Helper()
	pc, err := NewPostgresTestContainerWithDBE(ctx, dbName)
	require.NoError(t, err)
	return pc
}

// NewPostgresTestContainerWithDBE creates a new PostgreSQL test container with a specific database name.
// Returns error instead of using require.NoError, suitable for TestMain usage.
func NewPostgresTestContainerWithDBE(ctx context.Context, dbName string) (*PostgresTestContainer, error) {
	const (
		defaultUser     = "postgres"
		defaultPassword = "secret"
	)

	req := testcontainers.ContainerRequest{
		Image:        "postgres:17",
		ExposedPorts: []string{"5432/tcp"},
		Env: map[string]string{
			"POSTGRES_PASSWORD": defaultPassword,
			"POSTGRES_DB":       dbName,
		},
		WaitingFor: wait.ForAll(
			wait.ForLog("database system is ready to accept connections").WithOccurrence(2),
			wait.ForListeningPort("5432/tcp"),
		).WithDeadline(time.Minute),
	}

	started, err := startMapped(ctx, &req, "postgres", "5432")
	if err != nil {
		return nil, err
	}

	return &PostgresTestContainer{
		Container: started.container,
		Host:      started.host,
		Port:      nat.Port(started.port.String()),
		User:      defaultUser,
		Password:  defaultPassword,
		Database:  dbName,
	}, nil
}

// ConnectionString returns the PostgreSQL connection string for this container
func (pc *PostgresTestContainer) ConnectionString() string {
	return fmt.Sprintf("postgres://%s:%s@%s:%d/%s?sslmode=disable",
		pc.User, pc.Password, pc.Host, pc.Port.Int(), pc.Database)
}

// Close terminates the container
func (pc *PostgresTestContainer) Close(ctx context.Context) error {
	return pc.Container.Terminate(ctx)
}
