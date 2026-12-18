# -*- coding: binary -*-
require 'spec_helper'
require 'openssl'

RSpec.describe 'SSLVersion selection' do
  let(:loopback) { '127.0.0.1' }
  let(:key) { OpenSSL::PKey::RSA.new(2048) }
  let(:cert) do
    OpenSSL::X509::Certificate.new.tap do |c|
      c.version = 2
      c.serial = 1
      c.subject = c.issuer = OpenSSL::X509::Name.parse('/CN=test')
      c.public_key = key.public_key
      c.not_before = Time.now - 60
      c.not_after = Time.now + 3600
      c.sign(key, OpenSSL::Digest::SHA256.new)
    end
  end

  before do
    # rex-text is not a dependency of this gem, so stand in for the parts the server context needs
    stub_const('Rex::Text', double('Rex::Text', rand_text: 'a' * 16))
    allow(Rex::Socket::Ssl).to receive(:ssl_generate_certificate).and_return([key, cert, nil])
  end

  # Connects a client to a server and returns the negotiated version
  def negotiate(server_version:, client_version:)
    server = Rex::Socket::SslTcpServer.create(
      'LocalHost' => loopback, 'LocalPort' => 0, 'SSL' => true, 'SSLVersion' => server_version
    )
    accept_thread = Thread.new { server.accept }
    client = Rex::Socket::Tcp.create(
      'PeerHost' => loopback, 'PeerPort' => server.local_address.ip_port, 'SSL' => true, 'SSLVersion' => client_version
    )
    client.sslsock.ssl_version
  ensure
    client&.close
    accept_thread&.join(2)&.value&.close
    server&.close
  end

  it 'lists TLS1.3 as a supported version' do
    expect(Rex::Socket::SslTcp.supported_ssl_methods).to include('TLS1.3')
  end

  it 'uses TLS 1.3 when the client asks for it' do
    expect(negotiate(server_version: 'Auto', client_version: 'TLS1.3')).to eq('TLSv1.3')
  end

  it 'uses TLS 1.3 when the server asks for it' do
    expect(negotiate(server_version: 'TLS1.3', client_version: 'Auto')).to eq('TLSv1.3')
  end

  it 'still uses TLS 1.2 when the client asks for it' do
    expect(negotiate(server_version: 'Auto', client_version: 'TLS1.2')).to eq('TLSv1.2')
  end

  it 'does not let a TLS 1.3 client fall back to TLS 1.2' do
    expect { negotiate(server_version: 'TLS1.2', client_version: 'TLS1.3') }.to raise_error(OpenSSL::SSL::SSLError)
  end

  it 'does not let a TLS 1.3 server accept a TLS 1.2 client' do
    expect { negotiate(server_version: 'TLS1.3', client_version: 'TLS1.2') }.to raise_error(OpenSSL::SSL::SSLError)
  end
end
