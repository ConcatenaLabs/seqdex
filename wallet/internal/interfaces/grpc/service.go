package grpc_interface

import (
	"context"
	"fmt"
	"math/big"
	"strings"
	"sync"
	"time"

	pb "github.com/aejkcs50/seqdex/wallet/api-spec/protobuf/gen/go/ocean/v1"
	appconfig "github.com/aejkcs50/seqdex/wallet/internal/app-config"
	grpc_handler "github.com/aejkcs50/seqdex/wallet/internal/interfaces/grpc/handler"
	grpc_interceptor "github.com/aejkcs50/seqdex/wallet/internal/interfaces/grpc/interceptor"
	log "github.com/sirupsen/logrus"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"
)

var (
	tlsKeyFile        = "key.pem"
	tlsCertFile       = "cert.pem"
	serialNumberLimit = new(big.Int).Lsh(big.NewInt(1), 128)
)

type service struct {
	config                   ServiceConfig
	appConfig                *appconfig.AppConfig
	grpcServer               *grpc.Server
	chCloseStreamConnections chan (struct{})
	closeStreams             *sync.Once
	stopGrpcOnce             sync.Once
	stopServicesOnce         sync.Once
	drainListeners           func(context.Context) error
	rpcCtx                   context.Context
	cancelRPCs               context.CancelFunc
	gracefulStopTimeout      time.Duration
	forceStopTimeout         time.Duration

	log  func(format string, a ...interface{})
	warn func(err error, format string, a ...interface{})
}

func NewService(config ServiceConfig, appConfig *appconfig.AppConfig) (*service, error) {
	logFn := func(format string, a ...interface{}) {
		format = fmt.Sprintf("service: %s", format)
		log.Infof(format, a...)
	}
	warnFn := func(err error, format string, a ...interface{}) {
		format = fmt.Sprintf("account service: %s", format)
		log.WithError(err).Warnf(format, a...)
	}
	if err := config.validate(); err != nil {
		return nil, fmt.Errorf("invalid config: %s", err)
	}
	if err := appConfig.Validate(); err != nil {
		return nil, fmt.Errorf("invalid app config: %s", err)
	}

	if !config.insecure() {
		if err := generateTLSKeyPair(
			config.TLSLocation, config.ExtraIPs, config.ExtraDomains,
		); err != nil {
			return nil, fmt.Errorf("error while creating TLS keypair: %s", err)
		}
		logFn("created TLS keypair in path %s", config.TLSLocation)
	}
	chCloseStreamConnections := make(chan struct{})
	rpcCtx, cancelRPCs := context.WithCancel(context.Background())
	return &service{
		config:                   config,
		appConfig:                appConfig,
		chCloseStreamConnections: chCloseStreamConnections,
		closeStreams:             &sync.Once{},
		rpcCtx:                   rpcCtx,
		cancelRPCs:               cancelRPCs,
		log:                      logFn,
		warn:                     warnFn,
	}, nil
}

func (s *service) Start() error {
	s.appConfig.BlockchainScanner().Start()
	s.log("started blockchain scanner")

	srv, err := s.start()
	if err != nil {
		return err
	}

	s.log("start listening on %s", s.config.address())

	s.grpcServer = srv
	return nil
}

func (s *service) Stop() {
	onlyGrpcServer := true
	allServices := !onlyGrpcServer
	s.stop(allServices)
	s.log("shutdown")
}

func (s *service) start() (*grpc.Server, error) {
	if s.rpcCtx == nil {
		s.rpcCtx, s.cancelRPCs = context.WithCancel(context.Background())
	}
	grpcConfig := []grpc.ServerOption{
		grpc_interceptor.UnaryInterceptorWithShutdown(s.rpcCtx),
		grpc_interceptor.StreamInterceptorWithShutdown(s.rpcCtx),
	}
	if !s.config.insecure() {
		creds, err := credentials.NewServerTLSFromFile(
			s.config.tlsCertPath(), s.config.tlsKeyPath(),
		)
		if err != nil {
			return nil, err
		}
		grpcConfig = append(grpcConfig, grpc.Creds(creds))
	}

	if s.config.insecure() && !s.config.loopbackOnly() {
		log.Warnf(
			"service: listening on %s without TLS; the wallet API has no authentication",
			s.config.address(),
		)
	}

	lis, err := s.config.listener()
	if err != nil {
		return nil, err
	}

	grpcServer := grpc.NewServer(grpcConfig...)

	walletHandler := grpc_handler.NewWalletHandler(s.appConfig.WalletService())
	pb.RegisterWalletServiceServer(grpcServer, walletHandler)

	s.log("registered wallet handler on public interface")

	accountHandler := grpc_handler.NewAccountHandler(s.appConfig.AccountService())
	txHandler := grpc_handler.NewTransactionHandler(s.appConfig.TransactionService())
	notifyHandler := grpc_handler.NewNotificationHandler(
		s.appConfig.NotificationService(), s.chCloseStreamConnections,
	)

	pb.RegisterAccountServiceServer(grpcServer, accountHandler)
	pb.RegisterTransactionServiceServer(grpcServer, txHandler)
	pb.RegisterRecoveryServiceServer(grpcServer, grpc_handler.NewRecoveryHandler(s.appConfig.TransactionService()))
	pb.RegisterNotificationServiceServer(grpcServer, notifyHandler)
	healthpb.RegisterHealthServer(grpcServer, newHealthServer(s.appConfig.BlockchainScanner(), s.chCloseStreamConnections))
	s.log("registered account handler on public interface")
	s.log("registered transaction handler on public interface")
	s.log("registered notification handler on public interface")

	go grpcServer.Serve(lis)

	switch {
	case s.appConfig.WithAutoInit():
		go s.autoInitAndUnlock()
	case s.appConfig.WithAutoUnlock():
		go s.autoUnlock()
	}

	return grpcServer, nil
}

// gracefulStopTimeout is how long a stop waits for calls in progress to end before it cuts them.
const gracefulStopTimeout = 10 * time.Second

// forceStopTimeout is the hard upper bound a stop waits for grpc.Server.Stop()
// after cancelling active handler contexts. In grpc-go, GracefulStop holds the
// server mutex across handlersWG.Wait(), so Stop() can block behind any handler
// that does not return promptly; bounding this wait guarantees scanner stop,
// listener drain, checkpoint persistence, and DB close are never starved.
const forceStopTimeout = 2 * time.Second

// listenerDrainTimeout is how long a stop waits for account scanner listeners
// to persist buffered coin/tx reports before closing the database.
const listenerDrainTimeout = 10 * time.Second

// stop ends every notification stream (closing the channel reaches every stream at once; a
// single send reached one, and GracefulStop then waited for the others, which clients keep
// open for good, until systemd killed the process), lets calls in progress end within
// gracefulStopTimeout, cancels active RPC contexts and cuts remaining calls within
// forceStopTimeout, halts all blockchain scanners, drains every in-flight report through
// the account listeners, saves final scan checkpoints, and only then closes the store.
func (s *service) stop(onlyGrpcServer bool) {
	if s.closeStreams != nil {
		s.closeStreams.Do(func() {
			if s.chCloseStreamConnections != nil {
				close(s.chCloseStreamConnections)
			}
			s.log("closed stream connections")
		})
	}

	if s.grpcServer != nil {
		s.stopGrpcOnce.Do(func() {
			gracefulTimeout := s.gracefulStopTimeout
			if gracefulTimeout <= 0 {
				gracefulTimeout = gracefulStopTimeout
			}
			forceTimeout := s.forceStopTimeout
			if forceTimeout <= 0 {
				forceTimeout = forceStopTimeout
			}

			done := make(chan struct{})
			go func() {
				s.grpcServer.GracefulStop()
				close(done)
			}()

			gracefulTimer := time.NewTimer(gracefulTimeout)
			select {
			case <-done:
				gracefulTimer.Stop()
				if s.cancelRPCs != nil {
					s.cancelRPCs()
				}
				s.log("stopped grpc server")
			case <-gracefulTimer.C:
				if s.cancelRPCs != nil {
					s.cancelRPCs()
				}
				stopDone := make(chan struct{})
				go func() {
					s.grpcServer.Stop()
					close(stopDone)
				}()
				forceTimer := time.NewTimer(forceTimeout)
				select {
				case <-done:
					forceTimer.Stop()
					s.log("stopped grpc server (calls still running after %s were cut)", gracefulTimeout)
				case <-stopDone:
					forceTimer.Stop()
					s.log("stopped grpc server (calls still running after %s were cut)", gracefulTimeout)
				case <-forceTimer.C:
					s.warn(nil, "forced grpc stop did not finish within %s after %s graceful wait; continuing shutdown", forceTimeout, gracefulTimeout)
				}
			}
		})
	}
	if onlyGrpcServer {
		return
	}

	s.stopServicesOnce.Do(func() {
		if s.appConfig == nil {
			return
		}
		if scanner := s.appConfig.BlockchainScanner(); scanner != nil {
			scanner.Stop()
			s.log("stopped blockchain scanner")
		}

		drainFn := s.drainListeners
		if drainFn == nil {
			drainFn = s.appConfig.DrainListeners
		}
		drainCtx, cancel := context.WithTimeout(context.Background(), listenerDrainTimeout)
		if err := drainFn(drainCtx); err != nil {
			s.warn(err, "timed out waiting for scanner listeners to drain")
		}
		cancel()

		if saver, ok := s.appConfig.BlockchainScanner().(interface{ SaveCheckpoints() }); ok {
			saver.SaveCheckpoints()
		}

		if rm := s.appConfig.RepoManager(); rm != nil {
			rm.Close()
			s.log("closed connection with db")
		}
	})
}

func (s *service) backgroundContext() context.Context {
	if s.rpcCtx != nil {
		return s.rpcCtx
	}
	return context.Background()
}

func (s *service) autoInitAndUnlock() {
	wallet := s.appConfig.WalletService()
	status := wallet.GetStatus(s.backgroundContext())
	if !status.IsInitialized {
		s.autoInit()
	}

	s.autoUnlock()
}

func (s *service) autoUnlock() {
	attempts := 0
	ctx := s.backgroundContext()
	wallet := s.appConfig.WalletService()
	for attempts < 3 {
		select {
		case <-s.chCloseStreamConnections:
			return
		default:
		}
		if err := wallet.Unlock(ctx, s.appConfig.Password); err != nil {
			attempts++
			s.warn(err, "failed to auto unlock, retrying...")
			timer := time.NewTimer(100 * time.Millisecond)
			select {
			case <-timer.C:
			case <-s.chCloseStreamConnections:
				timer.Stop()
				return
			}
			continue
		}
		s.log("wallet auto unlocked")
		return
	}
	s.warn(nil, "failed to auto unlock, the operation must be done manually")
}

func (s *service) autoInit() {
	attempts := 0
	ctx := s.backgroundContext()
	wallet := s.appConfig.WalletService()
	for attempts < 3 {
		select {
		case <-s.chCloseStreamConnections:
			return
		default:
		}
		mnemonic := strings.Split(s.appConfig.Mnemonic, " ")
		if err := wallet.CreateWallet(
			ctx, mnemonic, s.appConfig.Password,
		); err != nil {
			attempts++
			s.warn(err, "failed to auto init, retrying...")
			timer := time.NewTimer(100 * time.Millisecond)
			select {
			case <-timer.C:
			case <-s.chCloseStreamConnections:
				timer.Stop()
				return
			}
			continue
		}
		s.log("wallet auto initialized")
		return
	}
	s.warn(nil, "failed to auto initialize, the operation must be done manually")
}
