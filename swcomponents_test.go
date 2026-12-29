// Copyright 2024 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package psatoken

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func Test_SwComponents_Validate(t *testing.T) {
	scs := SwComponents[*SwComponent]{
		values: []*SwComponent{
			{
				MeasurementValue: &testMeasurementValue,
				SignerID:         &testSignerID,
			},
		},
	}

	assert.NoError(t, scs.Validate())

	scs = SwComponents[*SwComponent]{
		values: []*SwComponent{
			{
				MeasurementValue: &testMeasurementValue,
			},
		},
	}

	err := scs.Validate()
	assert.EqualError(t, err, "failed at index 0: signer ID: missing mandatory field")
}

func Test_SwComponents_Add(t *testing.T) {
	scs := SwComponents[*SwComponent]{
		values: []*SwComponent{
			{
				MeasurementValue: &testMeasurementValue,
				SignerID:         &testSignerID,
			},
		},
	}

	err := scs.Add(&SwComponent{
		MeasurementValue: &testMeasurementValue,
		SignerID:         &testSignerID,
	})

	require.NoError(t, err)
	assert.Len(t, scs.values, 2)

	err = scs.Add(&SwComponent{
		MeasurementValue: &testMeasurementValue,
	})
	assert.EqualError(t, err, "failed at index 0: signer ID: missing mandatory field")
}

func Test_SwComponents_null(t *testing.T) {
	expected := "failed at index 0: component is null"

	decoders := map[string]func(*SwComponents[*SwComponent]) error{
		"CBOR null":      func(scs *SwComponents[*SwComponent]) error { return scs.UnmarshalCBOR([]byte{0x81, 0xf6}) },
		"CBOR undefined": func(scs *SwComponents[*SwComponent]) error { return scs.UnmarshalCBOR([]byte{0x81, 0xf7}) },
		"JSON null":      func(scs *SwComponents[*SwComponent]) error { return scs.UnmarshalJSON([]byte(`[null]`)) },
	}

	for title, decode := range decoders {
		t.Run(title, func(t *testing.T) {
			var scs SwComponents[*SwComponent]
			require.NoError(t, decode(&scs))

			assert.EqualError(t, scs.Validate(), expected)

			_, err := scs.Values()
			assert.EqualError(t, err, expected)
		})
	}

	var scs SwComponents[*SwComponent]
	assert.EqualError(t, scs.Replace([]ISwComponent{(*SwComponent)(nil)}), expected)
}
