#--
# Cloud Foundry
# Copyright (c) [2009-2014] Pivotal Software, Inc. All Rights Reserved.
#
# This product is licensed to you under the Apache License, Version 2.0 (the "License").
# You may not use this product except in compliance with the License.
#
# This product includes a number of subcomponents with
# separate copyright notices and license terms. Your use of these
# subcomponents is subject to the terms and conditions of the
# subcomponent's license, as noted in the LICENSE file.
#++

require 'spec_helper'
require 'uaac_cli'

module CF::UAA
  describe 'Duplicate keys in UAA client responses' do
    let(:target) { 'https://uaa.example.test/uaa' }
    let(:response_body) do
      '{"resources":[{"client_id":"identity","resource_ids":["first"],"autoapprove":["openid"],"resource_ids":"none","autoapprove":false}],"startIndex":1,"itemsPerPage":1,"totalResults":1}'
    end

    before do
      Cli.configure('', nil, StringIO.new, true)
      Config.load('')
      Config.target = target
      allow(Config).to receive(:value).with(:token_type).and_return('bearer')
      allow(Config).to receive(:value).with(:access_token).and_return('test-token')
    end

    it 'keeps the last value when listing clients' do
      scim = Scim.new(target, 'bearer test-token')
      scim.set_request_handler do |url, method, _body, _headers|
        expect(method).to eq(:get)
        expect(URI.parse(url).path).to eq('/uaa/oauth/clients')
        [200, response_body, {'content-type' => 'application/json'}]
      end
      allow(Scim).to receive(:new).and_return(scim)

      result = Cli.run('clients')
      expect(result).to be_truthy, Cli.output.string
      expect(result).to eq(
        'identity' => {'resource_ids' => 'none', 'autoapprove' => false}
      )
    end

    ['curl -b /oauth/clients', 'curl -X Get -b /oauth/clients'].each do |command|
      it "prints the last value once for #{command}" do
        response = Net::HTTPOK.new('1.1', '200', 'OK')
        response['Content-Type'] = 'application/json'
        allow(response).to receive(:body).and_return(response_body)
        http = instance_double(Net::HTTP, :request => response, :use_ssl= => true)
        allow(Net::HTTP).to receive(:new).with('uaa.example.test', 443).and_return(http)

        result = Cli.run(command)
        expect(result).to be_truthy, Cli.output.string
        expect(JSON.parse(Cli.output.string).fetch('resources')).to eq(
          [{'client_id' => 'identity', 'resource_ids' => 'none', 'autoapprove' => false}]
        )
      end
    end

  end
end
