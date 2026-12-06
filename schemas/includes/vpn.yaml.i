vpn:
  kind: node
  description: Virtual private networks
  children:

    ipsec:
      kind: node
      script:
        name: vpn-ipsec
        priority: 61
        watch:
        - interfaces ipsec * interface-id
        - interfaces vti * key
        - interfaces vti * source-address
        - interfaces vti * remote-address
      description: IKEv2 site-to-site IPsec
      children:

        ike-profile:
          kind: tag_node
          anchor: true
          validators:
            regex: {pattern: '[A-Za-z0-9][A-Za-z0-9_-]{0,62}'}
          hints:
            name: name
          dependency: ipsec-ike-profile
          description: IKE negotiation settings
          children:

            proposal:
              kind: tag_node
              anchor: true
              validators:
                integer-range: {minimum: 1, maximum: 65535}
              hints:
                number: number

              description: Proposals in numeric preference order
              children:

                encryption:
                  kind: leaf_node
                  hints:
                    transform: Cipher or authenticated cipher to offer in this proposal
                  description: Encryption or authenticated-encryption transform
                  validators:
                    list: {values: "aes128 aes192 aes256 aes128gcm16 aes192gcm16 aes256gcm16 chacha20poly1305"}

                integrity:
                  kind: leaf_node
                  hints:
                    transform: HMAC integrity transform for a conventional cipher
                  description: Integrity for non-AEAD encryption
                  validators:
                    list: {values: "sha256 sha384 sha512"}

                prf:
                  kind: leaf_node
                  hints:
                    transform: Pseudorandom function for IKE key derivation
                  description: IKE pseudorandom function
                  validators:
                    list: {values: "prfsha256 prfsha384 prfsha512"}

                dh-group:
                  kind: leaf_node
                  hints:
                    group: Diffie-Hellman group for IKE key exchange
                  description: Key exchange group
                  validators:
                    list: {values: "modp2048 modp3072 modp4096 ecp256 ecp384 ecp521 curve25519"}

            rekey-time:
              kind: leaf_node
              hints:
                duration: Soft rekey interval, for example 50m
              description: Time before negotiating fresh keys
              validators:
                duration: {maximum: 4294967295}

            reauth-time:
              kind: leaf_node
              hints:
                duration: Interval before repeating IKE authentication, for example 8h
              description: Time before repeating authentication
              validators:
                duration: {maximum: 4294967295}

        esp-profile:
          kind: tag_node
          anchor: true
          validators:
            regex: {pattern: '[A-Za-z0-9][A-Za-z0-9_-]{0,62}'}
          hints:
            name: name
          dependency: ipsec-esp-profile
          description: ESP negotiation settings
          children:

            proposal:
              kind: tag_node
              anchor: true
              validators:
                integer-range: {minimum: 1, maximum: 65535}
              hints:
                number: number

              description: Proposals in numeric preference order
              children:

                encryption:
                  kind: leaf_node
                  hints:
                    transform: Cipher or authenticated cipher to offer in this proposal
                  description: Encryption or authenticated-encryption transform
                  validators:
                    list: {values: "aes128 aes192 aes256 aes128gcm16 aes192gcm16 aes256gcm16 chacha20poly1305"}

                integrity:
                  kind: leaf_node
                  hints:
                    transform: HMAC integrity transform for a conventional cipher
                  description: Integrity for non-AEAD encryption
                  validators:
                    list: {values: "sha256 sha384 sha512"}

                pfs-group:
                  kind: leaf_node
                  hints:
                    group: Diffie-Hellman group for child SA rekeying
                  description: Key exchange group
                  validators:
                    list: {values: "modp2048 modp3072 modp4096 ecp256 ecp384 ecp521 curve25519"}

            rekey-time:
              kind: leaf_node
              hints:
                duration: Soft rekey interval, for example 50m
              description: Time before negotiating fresh keys
              validators:
                duration: {maximum: 4294967295}

            lifetime:
              kind: leaf_node
              hints:
                duration: Hard SA lifetime, for example 1h
              description: Maximum child SA lifetime
              validators:
                duration: {maximum: 4294967295}

        peer:
          kind: tag_node
          anchor: true
          validators:
            regex: {pattern: '[A-Za-z0-9][A-Za-z0-9_-]{0,62}'}
          hints:
            name: name

          description: IKEv2 site-to-site connection
          children:

            include_schema:
            - file: generic/description.yaml.i
            - file: generic/disable.yaml.i

            local-address:
              kind: leaf_node
              hints:
                address: Local IPv4 or IPv6 endpoint
              description: Local IKE endpoint
              validators:
                mode: OR
                ipv4-address: {}
                ipv6-address: {}

            remote-address:
              kind: leaf_node
              hints:
                address-or-hostname: IPv4 address, IPv6 address or DNS hostname of the peer
              description: Remote IKE endpoint
              validators:
                wireguard-endpoint: {}

            ike-profile:
              kind: leaf_node
              hints:
                name: Configured IKE profile
              description: IKE profile
              validators:
                regex: {pattern: '[A-Za-z0-9][A-Za-z0-9_-]{0,62}'}
              depends: ipsec-ike-profile
              suggestors:
                config-path: {path: 'vpn ipsec ike-profile'}

            authentication:
              kind: node
              description: Peer credentials and identities
              children:

                local-id:
                  kind: leaf_node
                  hints:
                    identity: Identity presented to the peer, for example @west.example
                  description: local IKE identity
                  validators:
                    text: {}

                remote-id:
                  kind: leaf_node
                  hints:
                    identity: Expected peer identity, for example @east.example
                  description: remote IKE identity
                  validators:
                    text: {}

                pre-shared-key:
                  kind: leaf_node
                  hints:
                    secret: Shared key used to authenticate this peer
                  description: Shared secret for this peer
                  validators:
                    text: {}
                  secret: true

                certificate:
                  kind: node
                  description: X.509 authentication
                  children:

                    local-certificate:
                      kind: leaf_node
                      hints:
                        filename: Local PEM certificate under /config/auth/ipsec
                      description: File under /config/auth/ipsec
                      validators:
                        regex: {pattern: '[A-Za-z0-9][A-Za-z0-9_.-]{0,127}'}

                    private-key:
                      kind: leaf_node
                      hints:
                        filename: Unencrypted PEM private key under /config/auth/ipsec
                      description: File under /config/auth/ipsec
                      validators:
                        regex: {pattern: '[A-Za-z0-9][A-Za-z0-9_.-]{0,127}'}

                    trusted-ca:
                      kind: leaf_node
                      hints:
                        filename: Trusted CA certificate under /config/auth/ipsec
                      description: File under /config/auth/ipsec
                      validators:
                        regex: {pattern: '[A-Za-z0-9][A-Za-z0-9_.-]{0,127}'}
                      multi: true

            dead-peer-detection:
              kind: node
              description: IKE peer liveness
              children:

                interval:
                  kind: leaf_node
                  hints:
                    duration: Idle interval before a liveness probe, for example 30s
                  description: Idle interval before a liveness check
                  validators:
                    duration: {maximum: 4294967295}

            force-udp-encapsulation:
              kind: leaf_node
              description: Encapsulate ESP in UDP even without NAT
              valueless: true

            child:
              kind: tag_node
              anchor: true
              validators:
                regex: {pattern: '[A-Za-z0-9][A-Za-z0-9_-]{0,62}'}
              hints:
                name: name

              description: ESP child security association
              children:

                include_schema:
                - file: generic/description.yaml.i
                - file: generic/disable.yaml.i

                esp-profile:
                  kind: leaf_node
                  hints:
                    name: Configured ESP profile
                  description: ESP profile
                  validators:
                    regex: {pattern: '[A-Za-z0-9][A-Za-z0-9_-]{0,62}'}
                  depends: ipsec-esp-profile
                  suggestors:
                    config-path: {path: 'vpn ipsec esp-profile'}

                interface:
                  kind: leaf_node
                  hints:
                    interface: Configured XFRM or VTI interface
                  description: Routed XFRM or VTI interface
                  validators:
                    regex: {pattern: '(ipsec|vti)[0-9]+'}
                  depends: interface
                  suggestors:
                    ipsec-interfaces: {}

                local-prefix:
                  kind: leaf_node
                  hints:
                    prefix: Local IPv4 or IPv6 network in CIDR notation
                  description: local traffic selector
                  validators:
                    ip-prefix: {}
                  multi: true

                remote-prefix:
                  kind: leaf_node
                  hints:
                    prefix: Remote IPv4 or IPv6 network in CIDR notation
                  description: remote traffic selector
                  validators:
                    ip-prefix: {}
                  multi: true

                start-action:
                  kind: leaf_node
                  hints:
                    action: Wait for the peer, initiate immediately or initiate when traffic matches
                  description: Initial negotiation behavior
                  validators:
                    list: {values: "responder initiate on-demand"}

                dpd-action:
                  kind: leaf_node
                  hints:
                    action: Clear, restart or trap the child after peer failure
                  description: Action after dead peer detection
                  validators:
                    list: {values: "clear restart trap"}
