// Changed for Vaultwarden MCP in 2026 (see NOTICE): note about removed vectors.

//! Test vectors.
//!
//! Independent (generated with Python for the Go client: hashlib.pbkdf2_hmac, hmac, cryptography 50 for AES-CBC,
//! Argon2id and RSA-OAEP; not with this code). Inputs: password "correct horse battery staple", e-mail
//! "Vector.User@Example.com " (with a trailing space and capitals: the salt is the trimmed lower-case form).
//! PBKDF2: 600000 iterations. Argon2id: t=3, m=64 MiB, p=4, salt=SHA-256(e-mail). HKDF-Expand with "enc"/"mac".
//! EncString key: bytes 0..63 (type 2) and 32..63 (type 0), iv: bytes 100..115.

pub const PBKDF2_MASTER_KEY: &str =
    "d55c0243d150f9a51273a60b819105ebc960847263673ab4d5d99c4adcc35130";
pub const PBKDF2_HASH: &str = "lYQJq9wEX1k4ACFVKC4O2SVM3NhULxMxlVWdb7Lvxrc=";
pub const STRETCHED: &str = "501fe2835905fee7f62683609615f166bbd592613f873fc05a989de12e434d9dff5e2e41f16e1afd25cbd0c19d64f0d3f257b6cce795cb41edc414e8857f17ed";
pub const ARGON_MASTER_KEY: &str =
    "1fae7d30c702e045c359f0c02e70b97880ffbf67929308d487ae9be405a373e5";
pub const ARGON_HASH: &str = "ETn8kFuzjmeibmG7LkpcbtMet+iUc2L6H/ombDzuS6Q=";
pub const ENC2: &str = "2.ZGVmZ2hpamtsbW5vcHFycw==|ZXd6JOs1vDnGRQvMAWPJJtVbDMNE/aqpEnYPFVpoaV8=|qwEMvxS0/3YVkA33+MvXIqcK/GhokQAO8JI3bWoaxFQ=";
pub const ENC0: &str = "0.ZGVmZ2hpamtsbW5vcHFycw==|W6fUoVr5rWPN1J0xcBsl8tubjT8sX1M0pzbOY+3zkYA=";
pub const PLAIN: &str = "hello секрет ✓ 123";
pub const RSA_PRIV: &str = "MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQDySon2gZk7pEZhgPxbcE7/9B4JoUWPLoVMiZez/TGMxg73Bzci4lFbtsU6TejFoNtXDSau0mkNWqqJpLUvqWelIRkfhMWbsoYF+tXSQfFLQpbL8j7HFt+ApFmD+jvJ3c5hlZZQA/BKJuoTa5NZMRWmxMRjmOwDYAX4kDHaUJd1/y966q8jXkDJBd+NdmkZ8HSDipG1b4zlIp4AXQQ80ki3JRc+CMTVpQo33alJYJB6qphd6itivgw8mckKQgebOlMpw7E+GjrXaDbu16hXxtmwgkZwhf2jSbEBQC/ImmBjKyc9nm1VtAw0Jeq9ltzGUiDUqAL3SwOrurckWEv6SMIzAgMBAAECggEAXYyaKCtx1q1e31bGGSgL2JeQ4Xb7PIVhwmN9x2kDMK9oJ8kJaNapQxgWnqRmM6ggCERzoxxqo1VWcz69FmH6Oq/E236QLcWIKdbnp/7+A2j6gFRQGN6j/S93wJVlcFPL07HGD671oCvWRRlMEyv4iCOBEFODDOqOY6KJHRnw4QWeIL5DvDrszkH/VwussAdcupviMo1BlrtbzU1KQnJMuU5exy9JkuhzIjRH9UMXeOlMH/CNwH8HWPXlt32fRfHMjtkeUu6r7WwNGRw4/OSpFq7CPf8j+Y17dg/mdzWOakcbz7fxqN3Ahb3FuENA3g10i9ZuSOIwjGn6RJ6Xnkx3QQKBgQD8ai0Y/1rIF7Fuu0Np/scGdkQ2txqaNepedJNE0LkRXcKFG0SHkRhUJkuQSb2sQ5tLIb2Godwn6s5UkVOgXW81qgz0CjbEFOPjR2Prq8S8Fau+Oepyy4GTyN0DBIy/sgoiqf9Mk5sfjYAqgFStj4Fj5dSG5O2D95yHSs/oBvmIRwKBgQD1u4049VO/0sS5FhLofM92SZDZROnT+Cx8pVpNtcjvrzoFacRQBc3NrM+/tfQvHwOYkuPn1q/LT3m5IeQ3xuNKKz2GnGg1ztHBwWtMZxMh8QlE/QxY0UrGVxvn0Uk4csCkhIePyz/CcrQ0FA1nIKfrifMwpYBy2VKli2vG92VYtQKBgQCwKb4dwyHtojOQT5umH01yIhpLgZFMbTKMB5o8ndt71k8LLNOwNcCgAjYcloqM7oY0cnDexJptNYAZH3AY7PzPnEX8ECDWyqmdltaSxUfB6PH7ClqpEYT2ymoNUCCXLT/Ln49xN1c9Nzlq8DOpCg3I1b91AdMOlkKlXb4qdquywwKBgQCM4YL8pcHnFupMBri+a1fxxAl0VwsLyJuQtqgIJ3FU4QwNsG6pRjqQcUQF8EZXgZtpLMXW1AGjOSRbHHAf/jmu+w1iEGe6eaFOSRrACdQxQGSFFeKvRQZuoeBQzm8BGuERMR4bNXaPf32K4fgxKMq8wjEXsbrrnWbBnCYlQw7qhQKBgEXBkCctHAie7LcdJCbPZW3hd/5Mf5aqzCdvvitQAybk/ZiLXwUdnJUpAxZXpGXHaA7h6yX4mN0XyicqF9210xflYfTfExG38puOor8361N0PQFEZXYU0f4AzDM1FesKsfzAqnnIuIqpsBXjPqzyQ3+64Z/cIaus0K3EP8SACvBb";
pub const RSA_CT: &str = "4.mrEVPqCE9119GTe9ZnYI78+NsowqWfeg58t6lD4PCprEQRQMTH2KctBY9t5DtEGqEwzO4BRAchnw1xMBRv8IJjsVgdd3ZTPebWAsbK8mWoRx7e9TJghymdNkxY+hp+tBk8HXAbY5FPj/Ht2yCRKmCHeyLBA7KIL9BAx1Rqsrh21MljP1bfEF0v/THvFtoOMkc0Z94PuQVdpz4PyUDAQcrEbP+airXCl75yySAnPTmPwI/27yXldx8KMEvmCvu0mnniNwNak7nSW6b1GHkeBNuI7l6usX9PmbD/DLS1ha9a/CwUz7Ff5RKLXvPXOYatxPwnOLL37tb/z/eph9aQHhNw==";
pub const RSA_PLAIN: &str = "0708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f40414243444546";
