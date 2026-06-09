import random

# PRF PARAMETERS (16-bit)
n = 16          # block size = 16 bits
MOD = 2**n      # modulus = 2^16

# Random 16-bit key components (a, b)
a = random.randint(0, 2**n - 1)     
b = random.randint(0, 2**n - 1)    

def PRF(x):
    """
    Simple 16-bit pseudorandom function:
        F_k(x) = (a * x + b) mod 2^16
    """
    return (a*x + b) % MOD

# Feistel Network PRP (3-round, 16-bit block)
def Feistel_PRP(x):

    # Split the 16-bit plaintext into 8-bit halves
    L = x >> 8
    R = x & 0xFF

    # Perform 3 Feistel rounds using the same PRF key
    for _ in range(3):

        # Round function F(R) must be 8 bits -> take LSB 8 bits of PRF output
        F = PRF(R) & 0xFF
        Lnew = R
        Rnew = (L ^ F) & 0xFF   # mask to keep 8-bit value (avoiding the python XORing overflow)

        L = Lnew
        R = Rnew
    ciphertext = (R << 8) | L
    return ciphertext

# True Random Permutation (Generate ONE fixed random permutation)
perm = list(range(2**n))
random.shuffle(perm)

def TrueRandomPermutation(x):
    
    return perm[x]

# Distinguisher
def Distinguisher(oracle):
    """
    The distinguisher tries to detect whether 'oracle' is:
        - the PRP (PRP)
        - or a True Random Permutation (TrueRandomPermutation)

    It does this by flipping 1 input bit and measuring how many output bits change.
    """
    # choose a random 16-bit input
    x = random.randint(0, 2**n)
    y = x ^ 1   # creates a minimal input change that adds diffusion  

    # Query the oracle (unknown function) on both inputs
    fx = oracle(x)   # output before flipping 1 bit
    fy = oracle(y)   # output after flipping 1 bit

    diff = fx ^ fy    # XOR reveals which output bits flipped
    changes_bits = bin(diff).count("1")     # Count how many output bits changed
    return changes_bits

def Experiment(trials, show_first):
    """
    Runs the distinguishing experiment 'trials' times.
    In each trial, the oracle is randomly selected to be:
        - PRP (Encrypt_PRP)
        - or True Random Permutation (TrueRandomPermutation)
    The distinguisher then tries to guess which one it is.
    """

    Counter_successGuess = 0

    print("\n=== Distinguishing Experiment ===")
    print(f"Total trials: {trials}")
    print("---------------------------------\n")

    for i in range(1, trials + 1):
        b = random.randint(0 , 1)
        if ( b == 0):
            oracle = Feistel_PRP
            is_prp = True
            oracle_name = "PRP  (Feistel)"
        else:
            oracle = TrueRandomPermutation
            is_prp = False
            oracle_name = "RAND (True Random Permutation)"
        
        NumOfChangesbits = Distinguisher(oracle)
        # Count correct guesses
        guess_is_prp = (NumOfChangesbits < 6)
        success = (guess_is_prp == is_prp)            
        
        if success:
            Counter_successGuess += 1
        
        # print only for first N trials
        if i <= show_first:
            print(f"Trial {i}:")
            print(f"  Oracle chosen:     {oracle_name}")
            print(f"  Changed bits:      {NumOfChangesbits}/16")
            print(f"  Guess:             {'PRP' if guess_is_prp else 'Random'}")
            print(f"  Ground truth:      {'PRP' if is_prp else 'Random'}")
            print(f"  Result:            {'Correct' if success else 'Wrong'}")
            print("-----------------------------------------------------")


    # Print accuracy of distinguisher
    accuracy = Counter_successGuess / trials
    print("Distinguisher accuracy:", accuracy)

if __name__ == "__main__":

    trials = 500
    show_first = 5
    
    plaintext = 0x1234
    prp_ciphertext = Feistel_PRP(plaintext)
    
    print("Example PRP encryption:")
    print("  plaintext :", hex(plaintext))
    print("  ciphertext:", hex(prp_ciphertext))

    random_permutation_ciphertext = TrueRandomPermutation(plaintext)
    print("\nExample True Random Permutation Output:")
    print("  Plaintext  :", hex(plaintext))
    print("  Output     :", hex(random_permutation_ciphertext))
   
   
    # run the distinguishing experiment
    Experiment(trials, show_first)




