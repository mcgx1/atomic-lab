package evolution

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
)

const ConfigSchema = "atomic.evolution.config/v1"

// Config is loaded from a local JSON file. It never contains the API token:
// C2.TokenEnv names an environment variable and C2.TokenFile points to a
// local secret file. Omitting a section keeps its safe defaults.
type Config struct {
	Schema   string         `json:"schema"`
	Policy   Policy         `json:"policy"`
	Selector SelectorConfig `json:"selector"`
	C2       C2Config       `json:"c2"`
	Build    BuildConfig    `json:"build"`
}

func DefaultConfig() Config {
	return Config{
		Schema:   ConfigSchema,
		Policy:   DefaultPolicy(),
		Selector: DefaultSelectorConfig(),
		C2:       DefaultC2Config(),
		Build:    DefaultBuildConfig(),
	}
}

func (c Config) Validate() error {
	if c.Schema != ConfigSchema {
		return fmt.Errorf("config: schema must be %q", ConfigSchema)
	}
	if _, err := NewGovernor(c.Policy); err != nil {
		return err
	}
	if err := c.Selector.Validate(); err != nil {
		return err
	}
	if err := c.C2.Validate(); err != nil {
		return err
	}
	if err := c.Build.Validate(); err != nil {
		return err
	}
	return nil
}

// LoadConfig strictly overlays a JSON config onto DefaultConfig. Unknown
// keys are errors, as is trailing non-whitespace content.
func LoadConfig(path string) (Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Config{}, fmt.Errorf("config: read: %w", err)
	}
	return DecodeConfigStrict(data)
}

func DecodeConfigStrict(data []byte) (Config, error) {
	cfg := DefaultConfig()
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return Config{}, fmt.Errorf("config: decode: %w", err)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		if err == nil {
			return Config{}, errors.New("config: trailing JSON value")
		}
		return Config{}, fmt.Errorf("config: trailing data: %w", err)
	}
	if err := cfg.Validate(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}
