#--
# Cloud Foundry
# Copyright (c) Cloud Foundry. All Rights Reserved.
#
# This product is licensed to you under the Apache License, Version 2.0 (the "License").
# You may not use this product except in compliance with the License.
#
# This product includes a number of subcomponents with
# separate copyright notices and license terms. Your use of these
# subcomponents is subject to the terms and conditions of the
# subcomponent's license, as noted in the LICENSE file.
#++

require 'http-cookie'
require 'uaa/http'

module CF::UAA

module HttpCookieSupport
  module CookieHeader
    def cookie_value(uri)
      # Use the jar's native cookies, not HTTPClient's deprecated WebAgent wrappers.
      cookies = jar.cookies(uri)
      ::HTTP::Cookie.cookie_value(cookies) unless cookies.empty?
    end
  end

  private

  def http_request(uri)
    super.tap do |http|
      manager = http.cookie_manager
      manager.extend(CookieHeader) if manager.instance_of?(::HTTPClient::CookieManager)
    end
  end
end

Http.prepend(HttpCookieSupport)

end
