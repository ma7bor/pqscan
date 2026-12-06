using System.Security.Cryptography;

var rsa = RSA.Create(2048);
var kem = MLKem.GenerateKey(MLKemAlgorithm.MLKem768);
