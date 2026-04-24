package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"flag"

	"fmt"
	"io/ioutil"
	"log"
	"net"
	"os"
	"sync"
	"time"

	pb "P3/protofiles/bank"

	"go.etcd.io/bbolt"
	"golang.org/x/crypto/bcrypt"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
)

type TxState string

const (
	StateInit      TxState = "INIT"
	StatePrepared  TxState = "PREPARED"
	StateCommitted TxState = "COMMITTED"
	StateAborted   TxState = "ABORTED"
)

type TransactionRecord struct {
	Response  interface{}
	Timestamp time.Time
}

type ParticipantTx struct {
	TxID      string
	State     TxState
	Username  string
	Amount    float64
	Type      string // "debit" or "credit"
	Timestamp time.Time
}

var (
	bankName = flag.String("name", "", "Bank name (e.g., bank1, bank2, etc.)")
	bankPort = flag.String("port", "50051", "Port to listen on")
)

type BankServer struct {
	pb.UnimplementedBankServer
	users        map[string]*pb.User
	transactions sync.Map
	txState      sync.Map
	mu           sync.Mutex
	name         string
	db           *bbolt.DB
}

func loggingInterceptor(ctx context.Context, req interface{}, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (interface{}, error) {
	start := time.Now()

	clientIP := "unknown"
	if p, ok := peer.FromContext(ctx); ok {
		clientIP = p.Addr.String()
	}

	log.Printf("[%s:%s] Received %s request from %s: %+v",
		*bankName, *bankPort, info.FullMethod, clientIP, req)

	resp, err := handler(ctx, req)

	duration := time.Since(start)
	st, _ := status.FromError(err)
	log.Printf("[%s:%s] Completed %s => Status: %s, Duration: %v, Error: %v",
		*bankName, *bankPort, info.FullMethod, st.Code(), duration, err)

	return resp, err
}

func HashPasswordBCrypt(password string) (string, error) {
	// cost: bcrypt.DefaultCost (10) is fine; increase for greater hardness (11-14)
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return "", err
	}
	return string(hash), nil
}

// CheckPasswordBCrypt compares hashed and plain password
func CheckPasswordBCrypt(hashed string, password string) bool {
	err := bcrypt.CompareHashAndPassword([]byte(hashed), []byte(password))
	return err == nil
}

func (s *BankServer) AddUser(ctx context.Context, user *pb.User) (*pb.UserResponse, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	md, _ := metadata.FromIncomingContext(ctx)
	traceID := "none"
	if trace := md.Get("x-trace-id"); len(trace) > 0 {
		traceID = trace[0]
	}

	log.Printf("[%s:%s] AddUser transaction - TraceID: %s, UserID: %s",
		*bankName, *bankPort, traceID, user.Id)

	if _, exists := s.users[user.Id]; exists {
		return &pb.UserResponse{Success: false, Message: "User already exists"}, nil
	}
	// s.users[user.Id] = user
	// return &pb.UserResponse{Success: true, Message: "User added successfully"}, nil
	hashed, err := HashPasswordBCrypt(user.Password)
	if err != nil {
		return &pb.UserResponse{Success: false, Message: "internal error"}, nil
	}
	user.Password = hashed
	s.users[user.Id] = user

	// if err := s.saveUserToDB(user); err != nil {
	//     log.Printf("Failed to persist user %s: %v", user.Id, err)
	// }
	return &pb.UserResponse{Success: true, Message: "User added successfully"}, nil

}

func (s *BankServer) loadAllUsersFromDB() {
	s.db.View(func(tx *bbolt.Tx) error {
		bucket := tx.Bucket([]byte("users"))
		if bucket == nil {
			return nil
		}
		return bucket.ForEach(func(k, v []byte) error {
			var user pb.User
			if err := json.Unmarshal(v, &user); err == nil {
				s.users[user.Id] = &user
			}
			return nil
		})
	})
	log.Printf("[%s] Recovered %d users from disk", s.name, len(s.users))
}

func (s *BankServer) ValidateUser(ctx context.Context, creds *pb.Credentials) (*pb.ValidationResponse, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	clientIP := "unknown"
	if p, ok := peer.FromContext(ctx); ok {
		clientIP = p.Addr.String()
	}

	log.Printf("[%s:%s] ValidateUser attempt from %s for user: %s",
		*bankName, *bankPort, clientIP, creds.Username)

	// fmt.Printf("ValidateUser called with username: %s, clientIP: %s\n", creds.Username, clientIP)

	user, exists := s.users[creds.Username]
	if !exists {
		// fmt.Printf("Validation failed for user: %s\n", creds.Username)
		return &pb.ValidationResponse{Valid: false}, nil
	}

	if !CheckPasswordBCrypt(user.Password, creds.Password) {
		// fmt.Printf("Validation failed for user: %s\n", creds.Username)
		return &pb.ValidationResponse{Valid: false}, nil
	}

	// fmt.Printf("Validation succeeded for user: %s\n", creds.Username)
	return &pb.ValidationResponse{Valid: true}, nil
}

func (s *BankServer) Debit(ctx context.Context, req *pb.DebitRequest) (*pb.TransactionResponse, error) {

	md, _ := metadata.FromIncomingContext(ctx)
	// fmt.Printf("Metadata extracted: %+v\n", md) // Debug: Print extracted metadata

	txIDs := md.Get("x-transaction-id")
	// fmt.Printf("Transaction IDs found: %v\n", txIDs) // Debug: Print transaction IDs

	if len(txIDs) == 0 {
		// fmt.Println("No transaction ID provided in metadata") // Debug: Log missing transaction ID
		return nil, status.Error(codes.InvalidArgument, "transaction ID required")
	}
	txID := txIDs[0]
	// fmt.Printf("Using transaction ID: %s\n", txID) // Debug: Log the transaction ID being used

	if val, exists := s.transactions.Load(txID); exists {
		record := val.(TransactionRecord)
		// fmt.Printf("Existing transaction found: %+v\n", record) // Debug: Log existing transaction details

		if time.Since(record.Timestamp) < 24*time.Hour {
			// fmt.Println("Returning cached transaction response") // Debug: Log cached response usage
			return record.Response.(*pb.TransactionResponse), nil
		}
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	user, exists := s.users[req.Username]
	if !exists {
		return nil, status.Errorf(codes.NotFound, "user not found")
	}

	if user.Balance < req.Amount {
		return nil, status.Errorf(codes.FailedPrecondition, "insufficient funds")
	}

	user.Balance -= req.Amount
	response := &pb.TransactionResponse{
		Success: true,
		Message: fmt.Sprintf("Debited %.2f from %s", req.Amount, req.Username),
	}

	s.transactions.Store(txID, TransactionRecord{
		Response:  response,
		Timestamp: time.Now(),
	})
	_ = s.saveUserToDB(user)

	return response, nil
}

func (s *BankServer) Credit(ctx context.Context, req *pb.CreditRequest) (*pb.TransactionResponse, error) {

	md, _ := metadata.FromIncomingContext(ctx)
	// fmt.Printf("Metadata extracted: %+v\n", md) // Debug: Print extracted metadata

	txIDs := md.Get("x-transaction-id")
	// fmt.Printf("Transaction IDs found: %v\n", txIDs) // Debug: Print transaction IDs

	if len(txIDs) == 0 {
		// fmt.Println("No transaction ID provided in metadata") // Debug: Log missing transaction ID
		return nil, status.Error(codes.InvalidArgument, "transaction ID required")
	}
	txID := txIDs[0]
	// fmt.Printf("Using transaction ID: %s\n", txID) // Debug: Log the transaction ID being used

	if val, exists := s.transactions.Load(txID); exists {
		record := val.(TransactionRecord)
		// fmt.Printf("Existing transaction found: %+v\n", record) // Debug: Log existing transaction details

		if time.Since(record.Timestamp) < 24*time.Hour {
			// fmt.Println("Returning cached transaction response") // Debug: Log cached response usage
			return record.Response.(*pb.TransactionResponse), nil
		}
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	user, exists := s.users[req.Username]
	if !exists {
		return nil, status.Errorf(codes.NotFound, "user not found")
	}
	log.Printf("[%s:%s] Starting credit for %s, current balance: %.2f", *bankName, *bankPort, req.Username, user.Balance)

	user.Balance += req.Amount
	response := &pb.TransactionResponse{
		Success: true,
		Message: fmt.Sprintf("Credited %.2f to %s", req.Amount, req.Username),
	}
	log.Printf("[%s:%s] Updated balance after credit: %.2f", *bankName, *bankPort, user.Balance)

	s.transactions.Store(txID, TransactionRecord{
		Response:  response,
		Timestamp: time.Now(),
	})
	_ = s.saveUserToDB(user)

	return response, nil
}

// func (s *BankServer) Prepare(ctx context.Context, req *pb.PrepareRequest) (*pb.PrepareResponse, error) {
//     s.mu.Lock()
//     defer s.mu.Unlock()

//     txID := req.TransactionId
//     if val, ok := s.txState.Load(txID); ok {
//         state := val.(ParticipantTx)
//         if state.State == StatePrepared {
//             return &pb.PrepareResponse{VoteCommit: true, Message: "Already prepared"}, nil
//         }
//         return &pb.PrepareResponse{VoteCommit: false, Message: "Already decided"}, nil
//     }

//     user, ok := s.users[req.Username]
//     if !ok {
//         return &pb.PrepareResponse{VoteCommit: false, Message: "User not found"}, nil
//     }

//     if req.Op == pb.PrepareRequest_DEBIT && user.Balance < req.Amount {
// 		return &pb.PrepareResponse{VoteCommit: false, Message: "Insufficient funds"}, nil
// 	}

//     s.txState.Store(txID, ParticipantTx{
//         TxID: txID, Username: req.Username, Amount: req.Amount,
//         Type: req.Type, State: StatePrepared, Timestamp: time.Now(),
//     })
// 	_ = s.saveTxToDB(ParticipantTx{
// 		TxID: txID, Username: req.Username, Amount: req.Amount,
// 		Type: req.Type, State: StatePrepared, Timestamp: time.Now(),
// 	})

//     log.Printf("[%s] Prepared Tx %s for %s %.2f (%s)", s.name, txID, req.Username, req.Amount, req.Type)
//     // return &pb.PrepareResponse{VoteCommit true, Message: "Prepared"}, nil
// 	return &pb.PrepareResponse{VoteCommit: true, Message: "Prepared"}, nil
// }

func (s *BankServer) Prepare(ctx context.Context, req *pb.PrepareRequest) (*pb.PrepareResponse, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	txID := req.TransactionId
	if val, ok := s.txState.Load(txID); ok {
		state := val.(ParticipantTx)
		if state.State == StatePrepared {
			return &pb.PrepareResponse{VoteCommit: true, Message: "Already prepared"}, nil
		}
		return &pb.PrepareResponse{VoteCommit: false, Message: "Already decided"}, nil
	}

	user, ok := s.users[req.Username]
	if !ok {
		return &pb.PrepareResponse{VoteCommit: false, Message: "User not found"}, nil
	}

	if req.Op == pb.PrepareRequest_DEBIT && user.Balance < req.Amount {
		return &pb.PrepareResponse{VoteCommit: false, Message: "Insufficient funds"}, nil
	}

	// Store PREPARED state
	txType := func() string {
		if req.Op == pb.PrepareRequest_DEBIT {
			return "debit"
		}
		return "credit"
	}()

	txRecord := ParticipantTx{
		TxID:      txID,
		Username:  req.Username,
		Amount:    req.Amount,
		Type:      txType,
		State:     StatePrepared,
		Timestamp: time.Now(),
	}

	s.txState.Store(txID, txRecord)
	_ = s.saveTxToDB(txRecord)

	log.Printf("[%s] Prepared Tx %s for %s %.2f (%s)", s.name, txID, req.Username, req.Amount, txType)
	return &pb.PrepareResponse{VoteCommit: true, Message: "Prepared"}, nil
}

func (s *BankServer) Commit(ctx context.Context, req *pb.CommitRequest) (*pb.CommitResponse, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	val, ok := s.txState.Load(req.TransactionId)
	if !ok {
		return &pb.CommitResponse{Success: false, Message: "Unknown transaction"}, nil
	}

	tx := val.(ParticipantTx)
	if tx.State == StateCommitted {
		return &pb.CommitResponse{Success: true, Message: "Already committed"}, nil
	}

	user := s.users[tx.Username]
	if tx.Type == "debit" {
		user.Balance -= tx.Amount
	} else if tx.Type == "credit" {
		user.Balance += tx.Amount
	}

	tx.State = StateCommitted
	_ = s.saveTxToDB(tx)
	s.txState.Store(req.TransactionId, tx)
	log.Printf("[%s] COMMIT Tx %s applied (%s %.2f)", s.name, req.TransactionId, tx.Type, tx.Amount)

	return &pb.CommitResponse{Success: true, Message: "Committed"}, nil
}

func (s *BankServer) Abort(ctx context.Context, req *pb.AbortRequest) (*pb.AbortResponse, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	val, ok := s.txState.Load(req.TransactionId)
	if !ok {
		return &pb.AbortResponse{Success: true, Message: "Already aborted or unknown"}, nil
	}

	tx := val.(ParticipantTx)
	tx.State = StateAborted
	_ = s.saveTxToDB(tx)

	s.txState.Store(req.TransactionId, tx)
	log.Printf("[%s] ABORT Tx %s", s.name, req.TransactionId)

	return &pb.AbortResponse{Success: true, Message: "Aborted"}, nil
}

func (s *BankServer) ProcessTransfer(ctx context.Context, req *pb.TransferRequest) (*pb.TransferResponse, error) {

	md, _ := metadata.FromIncomingContext(ctx)
	// fmt.Printf("Metadata extracted: %+v\n", md) // Debug: Print extracted metadata

	txIDs := md.Get("x-transaction-id")
	// fmt.Printf("Transaction IDs found: %v\n", txIDs) // Debug: Print transaction IDs

	if len(txIDs) == 0 {
		// fmt.Println("No transaction ID provided in metadata") // Debug: Log missing transaction ID
		return nil, status.Error(codes.InvalidArgument, "transaction ID required")
	}
	txID := txIDs[0]
	// fmt.Printf("Using transaction ID: %s\n", txID) // Debug: Log the transaction ID being used

	if val, exists := s.transactions.Load(txID); exists {
		record := val.(TransactionRecord)
		// fmt.Printf("Existing transaction found: %+v\n", record) // Debug: Log existing transaction details

		if time.Since(record.Timestamp) < 24*time.Hour {
			// fmt.Println("Returning cached transaction response") // Debug: Log cached response usage
			return record.Response.(*pb.TransferResponse), nil
		}
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	sender, exists := s.users[req.Sender]
	if !exists {
		// fmt.Printf("Sender not found: %s\n", req.Sender) // Debug: Log sender not found
		return nil, status.Errorf(codes.NotFound, "sender not found")
	}
	// fmt.Printf("Sender found: %s, current balance: %.2f\n", req.Sender, sender.Balance) // Debug: Log sender details

	if sender.Balance < req.Amount {

		return nil, status.Errorf(codes.FailedPrecondition, "insufficient funds")
	}
	sender.Balance -= req.Amount

	s.transactions.Store(txID, TransactionRecord{
		Response: &pb.TransferResponse{
			Success: false,
			Message: "Transfer in progress",
		},
		Timestamp: time.Now(),
	})

	receiver, exists := s.users[req.Receiver]
	if !exists {

		sender.Balance += req.Amount
		return nil, status.Errorf(codes.NotFound, "receiver not found")
	}
	receiver.Balance += req.Amount

	response := &pb.TransferResponse{
		Success: true,
		Message: fmt.Sprintf("Transferred %.2f from %s to %s", req.Amount, req.Sender, req.Receiver),
	}
	s.transactions.Store(txID, TransactionRecord{
		Response:  response,
		Timestamp: time.Now(),
	})

	return response, nil
}

func (s *BankServer) GetBalance(ctx context.Context, req *pb.BalanceQuery) (*pb.Balance, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	clientIP := "unknown"

	if p, ok := peer.FromContext(ctx); ok {
		clientIP = p.Addr.String()
	}

	log.Printf("[%s:%s] GetBalance request from %s for user: %s", *bankName, *bankPort, clientIP, req.Username)

	user, exists := s.users[req.Username]
	if !exists {
		log.Printf("[%s:%s] Balance check failed - user not found: %s", *bankName, *bankPort, req.Username)
		return nil, status.Errorf(codes.NotFound, "user not found")
	}

	log.Printf("[%s:%s] Balance returned for user %s: %.2f", *bankName, *bankPort, req.Username, user.Balance)
	return &pb.Balance{Amount: user.Balance}, nil
}

func (s *BankServer) GetAllUsers(ctx context.Context, _ *pb.Empty) (*pb.UserList, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	// fmt.Printf("GetAllUsers called, current user count: %d\n", len(s.users)) // Debug: Log the number of users

	users := make([]*pb.User, 0, len(s.users))
	for _, user := range s.users {
		// fmt.Printf("Adding user to list: %s\n", user.Id) // Debug: Log each user being added
		users = append(users, user)
	}

	// fmt.Printf("Returning user list with %d users\n", len(users)) // Debug: Log the final user list size
	return &pb.UserList{Users: users}, nil
}
func (s *BankServer) saveTxToDB(tx ParticipantTx) error {
	data, err := json.Marshal(tx)
	if err != nil {
		return err
	}
	return s.db.Update(func(btx *bbolt.Tx) error {
		bucket := btx.Bucket([]byte("txState"))
		return bucket.Put([]byte(tx.TxID), data)
	})
}

func (s *BankServer) loadAllTxFromDB() {
	s.db.View(func(btx *bbolt.Tx) error {
		bucket := btx.Bucket([]byte("txState"))
		if bucket == nil {
			return nil
		}
		return bucket.ForEach(func(k, v []byte) error {
			var tx ParticipantTx
			if err := json.Unmarshal(v, &tx); err == nil {
				s.txState.Store(tx.TxID, tx)
			}
			return nil
		})
	})
	log.Printf("[%s] Recovered transaction states from disk", s.name)
}

func (s *BankServer) saveUserToDB(user *pb.User) error {
	data, err := json.Marshal(user)
	if err != nil {
		return err
	}
	return s.db.Update(func(tx *bbolt.Tx) error {
		bucket := tx.Bucket([]byte("users"))
		return bucket.Put([]byte(user.Id), data)
	})
}

func main() {

	flag.Parse()

	if *bankName == "" {
		log.Fatal("Bank name must be specified with --name flag")
	}

	cert, err := tls.LoadX509KeyPair("certificates/bank-server.crt", "certificates/bank-server.key")
	if err != nil {
		log.Fatalf("Failed to load server certificate: %v", err)
	}

	caCert, err := ioutil.ReadFile("certificates/ca.crt")

	if err != nil {
		log.Fatalf("Failed to read CA certificate: %v", err)
	}
	caPool := x509.NewCertPool()
	caPool.AppendCertsFromPEM(caCert)

	creds := credentials.NewTLS(&tls.Config{
		Certificates: []tls.Certificate{cert},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    caPool,
	})

	server := grpc.NewServer(
		grpc.Creds(creds),
		grpc.UnaryInterceptor(loggingInterceptor),
	)

	bankServer := &BankServer{
		users: make(map[string]*pb.User),
		name:  *bankName,
	}

	dbPath := fmt.Sprintf("data/%s_tx.db", *bankName)
	os.MkdirAll("data", 0755)
	db, err := bbolt.Open(dbPath, 0600, nil)
	if err != nil {
		log.Fatalf("Failed to open tx db: %v", err)
	}
	bankServer.db = db
	bankServer.loadAllTxFromDB()
	bankServer.loadAllUsersFromDB()

	// Create bucket if not exists
	err = db.Update(func(tx *bbolt.Tx) error {
		_, err := tx.CreateBucketIfNotExists([]byte("txState"))
		// return err
		// _ , err := tx.CreateBucketIfNotExists([]byte("txState"))
		if err != nil {
			return err
		}
		_, err = tx.CreateBucketIfNotExists([]byte("users"))
		return err
	})
	if err != nil {
		log.Fatalf("Failed to create bucket: %v", err)
	}

	pb.RegisterBankServer(server, bankServer)

	lis, err := net.Listen("tcp", ":"+*bankPort)

	if err != nil {
		log.Fatalf("Failed to listen: %v", err)
	}

	log.Printf("[%s:%s] Bank server starting...", *bankName, *bankPort)

	if err := server.Serve(lis); err != nil {
		log.Fatalf("Failed to serve: %v", err)
	}
}
