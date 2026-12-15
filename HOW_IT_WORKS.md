# How it works
Everytime you stop typing for 0.25s, GitPurge reads the file and scans the file in 3 ways

1. Does it look like an known key
Services like AWS, GitHub, match a certain pattern, for eg : Fixed length, always start from AKIA, ghp, sk_live and so on, GitPurge has a pattern for each one, so these get a red error.

2. It checks the entropy (randomness) of the snippet to determine if it is a key or not for example 

```cpp
auto API_KEY = getAPIKey();
auto API_KEY = "x8Kq2mZpL9vR4nT7wY3c";
```

The first one is not random, hence it is not flagged, the second one is.
The ones that fail this check get a yellow warning instead.

It only does this on lines that mention TOKEN, KEY, auth, so other random looking hashes dont get flagged.

