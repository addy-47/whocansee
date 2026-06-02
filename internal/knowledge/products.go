package knowledge

import (
	"github.com/addy/whocansee/internal/model"
)

func ServiceConfigState(artifacts []model.Artifact) model.ConfigState {
	for _, a := range artifacts {
		if a.Type == model.ArtifactService {
			active := a.Data["active_state"]
			sub := a.Data["sub_state"]
			if active == "active" && sub == "running" {
				return model.ConfigEnabled
			}
			return model.ConfigDisabled
		}
	}
	return model.ConfigUnknown
}
