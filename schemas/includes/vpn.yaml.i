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
                  description: Encryption or authenticated-encryption transform
                  validators:
                    list: {values: "aes128 aes192 aes256 aes128gcm16 aes192gcm16 aes256gcm16 chacha20poly1305"}

                integrity:
                  kind: leaf_node
                  description: Integrity for non-AEAD encryption
                  validators:
                    list: {values: "sha256 sha384 sha512"}

                prf:
                  kind: leaf_node
                  description: IKE pseudorandom function
                  validators:
                    list: {values: "prfsha256 prfsha384 prfsha512"}

                dh-group:
                  kind: leaf_node
                  description: Key exchange group
                  validators:
                    list: {values: "modp2048 modp3072 modp4096 ecp256 ecp384 ecp521 curve25519"}

            rekey-time:
              kind: leaf_node
              description: Time before negotiating fresh keys
              validators:
                duration: {maximum: 4294967295}

            reauth-time:
              kind: leaf_node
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
                  description: Encryption or authenticated-encryption transform
                  validators:
                    list: {values: "aes128 aes192 aes256 aes128gcm16 aes192gcm16 aes256gcm16 chacha20poly1305"}

                integrity:
                  kind: leaf_node
                  description: Integrity for non-AEAD encryption
                  validators:
                    list: {values: "sha256 sha384 sha512"}

                pfs-group:
                  kind: leaf_node
                  description: Key exchange group
                  validators:
                    list: {values: "modp2048 modp3072 modp4096 ecp256 ecp384 ecp521 curve25519"}

            rekey-time:
              kind: leaf_node
              description: Time before negotiating fresh keys
              validators:
                duration: {maximum: 4294967295}

            lifetime:
              kind: leaf_node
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
              description: Local IKE endpoint
              validators:
                mode: OR
                ipv4-address: {}
                ipv6-address: {}

            remote-address:
              kind: leaf_node
              description: Remote IKE endpoint
              validators:
                wireguard-endpoint: {}

            ike-profile:
              kind: leaf_node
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
                  description: local IKE identity
                  validators:
                    text: {}

                remote-id:
                  kind: leaf_node
                  description: remote IKE identity
                  validators:
                    text: {}

                pre-shared-key:
                  kind: leaf_node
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
                      description: File under /config/auth/ipsec
                      validators:
                        regex: {pattern: '[A-Za-z0-9][A-Za-z0-9_.-]{0,127}'}

                    private-key:
                      kind: leaf_node
                      description: File under /config/auth/ipsec
                      validators:
                        regex: {pattern: '[A-Za-z0-9][A-Za-z0-9_.-]{0,127}'}

                    trusted-ca:
                      kind: leaf_node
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
                  description: ESP profile
                  validators:
                    regex: {pattern: '[A-Za-z0-9][A-Za-z0-9_-]{0,62}'}
                  depends: ipsec-esp-profile
                  suggestors:
                    config-path: {path: 'vpn ipsec esp-profile'}

                interface:
                  kind: leaf_node
                  description: Routed XFRM or VTI interface
                  validators:
                    regex: {pattern: '(ipsec|vti)[0-9]+'}
                  depends: interface
                  suggestors:
                    ipsec-interfaces: {}

                local-prefix:
                  kind: leaf_node
                  description: local traffic selector
                  validators:
                    ip-prefix: {}
                  multi: true

                remote-prefix:
                  kind: leaf_node
                  description: remote traffic selector
                  validators:
                    ip-prefix: {}
                  multi: true

                start-action:
                  kind: leaf_node
                  description: Initial negotiation behavior
                  validators:
                    list: {values: "responder initiate on-demand"}

                dpd-action:
                  kind: leaf_node
                  description: Action after dead peer detection
                  validators:
                    list: {values: "clear restart trap"}
