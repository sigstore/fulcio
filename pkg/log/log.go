// Copyright 2021 The Sigstore Authors.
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
	"fmt"
	"log"
	"time"

	"github.com/grpc-ecosystem/go-grpc-middleware/v2/interceptors/logging"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"goa.design/goa/v3/grpc/middleware"
	"google.golang.org/grpc/metadata"
)

// Logger set the default logger to development mode
var Logger *zap.SugaredLogger

func init() {
	ConfigureLogger("dev")
}

func ConfigureLogger(logType string) {
	var cfg zap.Config
	if logType == "prod" {
		cfg = zap.NewProductionConfig()
		cfg.EncoderConfig.LevelKey = "severity"
		cfg.EncoderConfig.MessageKey = "message"
	} else {
		cfg = zap.NewDevelopmentConfig()
		cfg.EncoderConfig.EncodeLevel = zapcore.CapitalColorLevelEncoder
		cfg.OutputPaths = []string{"stdout"}
	}
	logger, err := cfg.Build()
	if err != nil {
		log.Fatalln("createLogger", err)
	}
	Logger = logger.Sugar()
}

var CliLogger = createCliLogger()

func createCliLogger() *zap.SugaredLogger {
	cfg := zap.NewDevelopmentConfig()
	cfg.EncoderConfig.TimeKey = ""
	cfg.EncoderConfig.LevelKey = ""
	cfg.DisableCaller = true
	logger, err := cfg.Build()
	if err != nil {
		log.Fatalln("createLogger", err)
	}

	return logger.Sugar()
}

type requestIDMetadataKeyType string

const (
	requestIDMetadataKey requestIDMetadataKeyType = middleware.RequestIDMetadataKey
)

func ContextLogger(ctx context.Context) *zap.SugaredLogger {
	proposedLogger := Logger
	if ctx != nil {
		if md, ok := metadata.FromIncomingContext(ctx); ok {
			val := md.Get(string(requestIDMetadataKey))
			if len(val) == 1 {
				proposedLogger = proposedLogger.With(zap.String("requestID", val[0]))
			}
		}
	}

	return proposedLogger
}

// SetupGRPCLogging returns the logger and options for the gRPC logging
// interceptor, which logs one debug message per finished request.
func SetupGRPCLogging() (logging.Logger, []logging.Option) {
	return logging.LoggerFunc(logGRPCRequest), []logging.Option{
		// TODO: implement filters to eliminate health check log statements
		logging.WithLogOnEvents(logging.FinishCall),
		logging.WithDurationField(func(d time.Duration) logging.Fields {
			return logging.Fields{"grpc.time_ms", float32(d.Microseconds()) / 1000}
		}),
		logging.WithErrorFields(func(err error) logging.Fields {
			return logging.Fields{"error", err}
		}),
	}
}

// logGRPCRequest logs a finished request, renaming and dropping the
// interceptor's default fields to keep Fulcio's log format stable.
func logGRPCRequest(ctx context.Context, _ logging.Level, msg string, fields ...any) {
	var logFields []any
	for i := logging.Fields(fields).Iterator(); i.Next(); {
		key, value := i.At()
		switch key {
		case logging.SystemTag[0]:
			key = "system"
		case logging.ComponentFieldKey:
			key = "span.kind"
		case "grpc.code":
			msg = fmt.Sprintf("finished unary call with code %v", value)
		case logging.MethodTypeFieldKey, "grpc.error", "peer.address":
			continue
		}
		logFields = append(logFields, key, value)
	}
	ContextLogger(ctx).Debugw(msg, logFields...)
}
