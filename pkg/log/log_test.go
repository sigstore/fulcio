// Copyright 2026 The Sigstore Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//

package log

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/grpc-ecosystem/go-grpc-middleware/v2/interceptors/logging"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
)

// TestGRPCRequestLog pins the message and fields of the request log, since
// operators may parse or alert on them.
func TestGRPCRequestLog(t *testing.T) {
	tests := []struct {
		name        string
		err         error
		wantMessage string
		wantFields  map[string]any
	}{
		{
			name:        "success",
			wantMessage: "finished unary call with code OK",
			wantFields: map[string]any{
				"system":       "grpc",
				"span.kind":    "server",
				"grpc.service": "dev.sigstore.fulcio.v2.CA",
				"grpc.method":  "GetTrustBundle",
				"grpc.code":    "OK",
				"requestID":    "test-id",
			},
		},
		{
			name:        "error",
			err:         status.Error(codes.InvalidArgument, "bad request"),
			wantMessage: "finished unary call with code InvalidArgument",
			wantFields: map[string]any{
				"system":       "grpc",
				"span.kind":    "server",
				"grpc.service": "dev.sigstore.fulcio.v2.CA",
				"grpc.method":  "GetTrustBundle",
				"grpc.code":    "InvalidArgument",
				"requestID":    "test-id",
				"error":        "rpc error: code = InvalidArgument desc = bad request",
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			core, logs := observer.New(zapcore.DebugLevel)
			original := Logger
			Logger = zap.New(core).Sugar()
			t.Cleanup(func() { Logger = original })

			ctx := metadata.NewIncomingContext(t.Context(), metadata.Pairs("x-request-id", "test-id"))
			ctx = peer.NewContext(ctx, &peer.Peer{Addr: &net.TCPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 1234}})
			ctx, cancel := context.WithTimeout(ctx, time.Minute)
			defer cancel()

			logger, opts := SetupGRPCLogging()
			interceptor := logging.UnaryServerInterceptor(logger, opts...)
			info := &grpc.UnaryServerInfo{FullMethod: "/dev.sigstore.fulcio.v2.CA/GetTrustBundle"}
			_, err := interceptor(ctx, nil, info, func(context.Context, any) (any, error) { return nil, tt.err })
			if err != tt.err {
				t.Fatalf("got error %v, want %v", err, tt.err)
			}

			if logs.Len() != 1 {
				t.Fatalf("got %d log entries, want 1", logs.Len())
			}
			entry := logs.All()[0]
			if entry.Level != zapcore.DebugLevel {
				t.Errorf("got level %v, want debug", entry.Level)
			}
			if entry.Message != tt.wantMessage {
				t.Errorf("got message %q, want %q", entry.Message, tt.wantMessage)
			}

			fields := entry.ContextMap()
			for _, key := range []string{"grpc.start_time", "grpc.request.deadline"} {
				value, _ := fields[key].(string)
				if _, err := time.Parse(time.RFC3339, value); err != nil {
					t.Errorf("field %s: %v", key, err)
				}
				delete(fields, key)
			}
			if _, ok := fields["grpc.time_ms"].(float32); !ok {
				t.Errorf("got grpc.time_ms of type %T, want float32", fields["grpc.time_ms"])
			}
			delete(fields, "grpc.time_ms")
			if diff := cmp.Diff(tt.wantFields, fields); diff != "" {
				t.Errorf("unexpected fields (-want +got):\n%s", diff)
			}
		})
	}
}
