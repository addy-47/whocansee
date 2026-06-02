package collector

import (
	"context"

	"github.com/addy/whocansee/internal/model"
)

type Collector interface {
	Collect(ctx context.Context) ([]model.Artifact, error)
	Name() string
}

type Result struct {
	CollectorName string
	Artifacts     []model.Artifact
	Err           error
}

func RunAll(ctx context.Context, collectors ...Collector) []Result {
	results := make([]Result, len(collectors))
	for i, c := range collectors {
		artifacts, err := c.Collect(ctx)
		results[i] = Result{
			CollectorName: c.Name(),
			Artifacts:     artifacts,
			Err:           err,
		}
	}
	return results
}
