class VirusTotalService
  include HTTParty
  base_uri 'https://www.virustotal.com/vtapi/v2'

  def initialize(api_key = ENV['VIRUSTOTAL_API_KEY'])
    @api_key = api_key
  end

  def domain_report(domain)
    self.class.get("/domain/report", query: {
      apikey: @api_key,
      domain: domain
    })
  end

  # Add other API endpoints as needed
  # def ip_report(ip)
  #   self.class.get("/ip-address/report", query: {
  #     apikey: @api_key,
  #     ip: ip
  #   })
  # end
end