# app/services/reverse_ip_lookup_service.rb
class ReverseIpLookupService
  require 'net/http'
  require 'uri'
  require 'json'

  def self.perform(virus_total)
    ip_data = IpData.where(scan_id: virus_total.id).first
    return unless ip_data

    api_key = ENV["VIEWDNS_API_KEY"]
    return unless api_key

    lookups = ip_data.dns_resolutions.map do |resolution|
      ip = resolution['ip_address']
      next unless ip

      begin
        url = URI("https://api.viewdns.info/reverseip/?host=#{ip}&apikey=#{api_key}&output=json")
        response = Net::HTTP.get(url)
        json = JSON.parse(response)

        domain_list = (json["response"]["domains"] || []).map { |d| d["name"] }

        {
          ip: ip,
          domains: domain_list,
          looked_up_at: Time.now.utc
        }
      rescue => e
        Rails.logger.error "ViewDNS reverse lookup failed for #{ip}: #{e.message}"
        {
          ip: ip,
          domains: [],
          looked_up_at: Time.now.utc,
          error: e.message
        }
      end
    end.compact

    ip_data.update(reverse_ip_lookups: lookups)
  end
end
